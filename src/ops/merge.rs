use crate::{
    atomic_file::ensure_distinct_output,
    formats::{
        nca::validate_legacy_ticketless_nca_region_for_hash,
        ncz_stream::{prepare_ncz_region_with_cancel, reconstructed_nca_size},
        pfs0::build_from_sized_streams,
    },
    keys::KeySet,
    ops::{
        cnmt::{
            self, CnmtContent, CnmtInfo, ContentMetaType, base_title_id, discover_game_metadata,
            get_title_from_control_nca, parse_nacp_title, resolve_content_entry,
        },
        compress::{
            CompressOptions, compress_nsp, copy_plain_region, decompress_nsz,
            decompress_nsz_repaired,
        },
        container::{self, ContainerEntry},
        convert::game_info_preset_data,
        native_fs,
        native_xci::{self, XciSource},
        ncz_integrity::{
            ExpectedNca, copy_raw_member_verified_with_progress, discover_expected_ncas,
            restore_verified_ncz_to_stage, verify_prepared_ncz_readonly, verify_raw_member_region,
        },
        split::sanitize_filename,
        xci_output::{
            build_xci_auto_verified, build_xci_native_sources_verified, build_xci_virtual_verified,
            compress_xci_verified, publish_verified_xci,
        },
        xcz::{XczOptions, decompress_xcz, decompress_xcz_repaired},
    },
};
use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeFormat {
    Nsp,
    Xci,
}

impl MergeFormat {
    /// Always derive the output suffix from the selected container and
    /// compression flag, independent of the source package extension.
    pub fn output_extension(self, compress_after: bool) -> &'static str {
        match (self, compress_after) {
            (Self::Nsp, false) => "nsp",
            (Self::Nsp, true) => "nsz",
            (Self::Xci, false) => "xci",
            (Self::Xci, true) => "xcz",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MergeOptions {
    pub output_format: MergeFormat,
    pub compress_after: bool,
    pub use_game_title: bool,
    pub decompression_threads: usize,
    pub compression: CompressOptions,
}

#[derive(Debug, Clone)]
struct SourceInfo {
    original: PathBuf,
    path: PathBuf,
    entries: Vec<ContainerEntry>,
    cnmts: Vec<CnmtInfo>,
}

#[derive(Debug, Clone)]
struct Candidate {
    source: usize,
    cnmt: CnmtInfo,
}

/// A selected merge member retains the byte region in its parent NSP/XCI/NSZ
/// instead of creating group/item_00000 NCA copies. NCZ reconstruction is
/// written directly into the staged secure partition when supported.
#[derive(Clone, Debug)]
struct DirectMergeMember {
    name: String,
    path: PathBuf,
    offset: u64,
    encoded_len: u64,
    decoded_len: u64,
    ncz: bool,
    authenticated: Option<AuthenticatedMergeContent>,
}

#[derive(Clone, Debug)]
struct AuthenticatedMergeContent {
    sha256: [u8; 32],
    title_id: String,
}

/// CNMT type 6 identifies delta fragments used while applying an incremental
/// update. Many valid, distributable full-update NSPs deliberately omit those
/// fragments while retaining their original signed CNMT. Never try to
/// materialize absent fragments or rewrite the signed CNMT. When a fragment
/// *is* present, include it and preserve the existing size/hash checks.
/// All other content types remain required even if their files are missing.
fn may_omit_merge_delta(
    candidate: &Candidate,
    content: &CnmtContent,
    sources: &[SourceInfo],
) -> bool {
    cnmt::may_omit_absent_delta(candidate.cnmt.meta_type, true, content)
        && !sources[candidate.source]
            .entries
            .iter()
            .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".tik"))
}

fn include_merge_content(
    candidate: &Candidate,
    content: &CnmtContent,
    sources: &[SourceInfo],
) -> bool {
    if !may_omit_merge_delta(candidate, content, sources) {
        return true;
    }
    let wanted = format!("{}.nca", content.nca_id);
    sources
        .iter()
        .any(|source| resolve_content_entry(&source.entries, &wanted).is_some())
}

/// Prepared files are immutable for this operation. Cache discovery only
/// by literal path, preserve input order, and retain a source per original.
fn collect_prepared_merge_sources(
    prepared: &[(PathBuf, PathBuf)],
    cancel: &AtomicBool,
    mut discover: impl FnMut(usize, &Path) -> Result<(Vec<ContainerEntry>, Vec<CnmtInfo>, bool)>,
    log: &mut dyn FnMut(String),
    progress: &mut dyn FnMut(f32),
) -> Result<Vec<SourceInfo>> {
    let mut sources = Vec::<SourceInfo>::with_capacity(prepared.len());
    let mut seen = BTreeMap::<&std::ffi::OsStr, usize>::new();
    for (index, (original, path)) in prepared.iter().enumerate() {
        crate::cancel_io::check(cancel)?;
        if let Some(&prior) = seen.get(path.as_os_str()) {
            let mut source = sources[prior].clone();
            source.original = original.clone();
            sources.push(source);
        } else {
            let (entries, cnmts, legacy_partition_fallback) = discover(index, path)?;
            if legacy_partition_fallback {
                log(format!(
                    "구형 XCI 파티션 배치 감지: {} — Update/DLC 메타데이터를 추가 탐색했습니다",
                    original
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("input")
                ));
            }
            seen.insert(path.as_os_str(), index);
            sources.push(SourceInfo {
                original: original.clone(),
                path: path.clone(),
                entries,
                cnmts,
            });
        }
        progress(0.20 * (index + 1) as f32 / prepared.len() as f32);
    }
    crate::cancel_io::check(cancel)?;
    Ok(sources)
}

/// Two independent game groups can have the same display title and content
/// tag. Preserve the first published result, including destination aliases,
/// instead of letting the next group silently replace it.
fn distinct_group_output(
    directory: &Path,
    base_name: &str,
    extension: &str,
    base_id: &str,
    previous: &[PathBuf],
) -> Result<PathBuf> {
    for attempt in 0..=previous.len() {
        let name = match attempt {
            0 => format!("{base_name}.{extension}"),
            1 => format!("{base_name} [{base_id}].{extension}"),
            _ => format!("{base_name} [{base_id}-{attempt}].{extension}"),
        };
        let path = directory.join(name);
        let mut collision = false;
        for prior in previous {
            if crate::atomic_file::same_file(prior, &path)? {
                collision = true;
                break;
            }
        }
        if !collision {
            return Ok(path);
        }
    }
    bail!("Cannot choose a distinct merge destination for {base_id}")
}

pub fn merge_packages(
    inputs: &[PathBuf],
    output_dir: &Path,
    output_dir_explicit: bool,
    resource_dir: &Path,
    hactool: &Path,
    prod_keys: &Path,
    keys: &mut KeySet,
    options: &MergeOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<Vec<PathBuf>> {
    if inputs.len() < 2 {
        bail!("병합에는 최소 2개 입력 파일이 필요합니다");
    }
    // Hold read-only source handles across discovery and publication.
    // Windows also denies concurrent source writes or replacement.
    let input_guards = inputs
        .iter()
        .map(|path| -> Result<_> {
            crate::cancel_io::check(cancel)?;
            let file = crate::atomic_file::open_stable_input(path)?;
            let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
            Ok((path, file, stamp))
        })
        .collect::<Result<Vec<_>>>()?;
    fs::create_dir_all(output_dir)?;
    let temp = crate::workspace::temp_workspace("nsrp_merge_")?;
    let prepared_inputs = prepare_merge_inputs(
        inputs,
        temp.path(),
        options.decompression_threads,
        (options.output_format == MergeFormat::Xci).then_some(&*keys),
        Some((hactool, prod_keys)),
        cancel,
        log,
    )?;
    let sources = collect_prepared_merge_sources(
        &prepared_inputs,
        cancel,
        |index, path| {
            discover_game_metadata(
                path,
                &temp.path().join(format!("metadata_{index}")),
                hactool,
                prod_keys,
                cancel,
            )
            .with_context(|| format!("컨테이너 분석 실패: {}", path.display()))
        },
        log,
        progress,
    )?;

    let mut groups: BTreeMap<String, BTreeMap<String, Candidate>> = BTreeMap::new();
    for (source_index, source) in sources.iter().enumerate() {
        for cnmt in &source.cnmts {
            let base = base_title_id(&cnmt.title_id)?;
            let by_title = groups.entry(base).or_default();
            match by_title.get(&cnmt.title_id) {
                Some(old) if old.cnmt.version >= cnmt.version => {}
                _ => {
                    by_title.insert(
                        cnmt.title_id.clone(),
                        Candidate {
                            source: source_index,
                            cnmt: cnmt.clone(),
                        },
                    );
                }
            }
        }
    }
    let groups: Vec<(String, Vec<Candidate>)> = groups
        .into_iter()
        .filter_map(|(base, map)| {
            let values: Vec<_> = map.into_values().collect();
            let has_base = values
                .iter()
                .any(|c| c.cnmt.meta_type == ContentMetaType::Base);
            if has_base && has_multiple_sources(&values) {
                Some((base, values))
            } else {
                None
            }
        })
        .collect();
    if groups.is_empty() {
        bail!("본편과 업데이트/DLC가 함께 있는 병합 그룹을 찾지 못했습니다");
    }

    let mut outputs = Vec::new();
    let group_count = groups.len();
    for (group_index, (base_id, mut candidates)) in groups.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        candidates.sort_by_key(|c| (meta_order(c.cnmt.meta_type), c.cnmt.title_id.clone()));
        let missing_delta_fragments = candidates
            .iter()
            .flat_map(|candidate| {
                candidate
                    .cnmt
                    .contents
                    .iter()
                    .map(move |content| (candidate, content))
            })
            .filter(|(candidate, content)| !include_merge_content(candidate, content, &sources))
            .count();
        if missing_delta_fragments > 0 {
            log(format!(
                "병합: 원본 패키지에 없는 선택적 Delta Fragment {missing_delta_fragments}개를 제외합니다 (실제 게임 NCA는 계속 검증)"
            ));
        }
        let group_dir = temp.path().join(format!("group_{group_index}"));
        fs::create_dir_all(&group_dir)?;

        let group_output_dir = if output_dir_explicit {
            output_dir.to_path_buf()
        } else if let Some(base) = candidates
            .iter()
            .find(|candidate| candidate.cnmt.meta_type == ContentMetaType::Base)
        {
            sources[base.source]
                .original
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        } else {
            output_dir.to_path_buf()
        };
        fs::create_dir_all(&group_output_dir)?;

        let mut game_title = None;
        let mut title_control_staged = false;
        if options.use_game_title
            && let Some(base) = candidates
                .iter()
                .find(|c| c.cnmt.meta_type == ContentMetaType::Base)
            && let Some(control_name) = base.cnmt.control_nca_name()
        {
            let source = &sources[base.source];
            if let Some(entry) = resolve_content_entry(&source.entries, &control_name) {
                if options.output_format == MergeFormat::Xci
                    && !entry.name.to_ascii_lowercase().ends_with(".ncz")
                {
                    game_title = try_title_from_native_region(
                        source,
                        entry,
                        &group_dir.join("native_title"),
                        keys,
                        cancel,
                    )
                    .unwrap_or(None);
                    if game_title.is_some() {
                        log(
                            "XCI 병합: 제목용 Control NCA도 원본 바이트 영역에서 직접 읽음"
                                .to_owned(),
                        );
                    }
                }
                if game_title.is_none() {
                    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
                    let title_dir = group_dir.join("native_title");
                    if title_dir.exists() {
                        fs::remove_dir_all(&title_dir)?;
                    }
                    let control = group_dir.join("control.nca");
                    materialize_entry(&source.path, entry, &control, cancel)?;
                    title_control_staged = true;
                    game_title = get_title_from_control_nca(
                        &control,
                        hactool,
                        prod_keys,
                        &group_dir.join("title"),
                        cancel,
                    )
                    .unwrap_or(None);
                }
            }
        }
        let fallback = candidates
            .iter()
            .find(|candidate| candidate.cnmt.meta_type == ContentMetaType::Base)
            .or_else(|| candidates.first())
            .and_then(|candidate| sources.get(candidate.source))
            .and_then(|source| source.original.file_stem().and_then(|stem| stem.to_str()))
            .map(strip_bracket_tags)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "Merged".to_owned());
        let game_title = sanitize_filename(game_title.as_deref().unwrap_or(&fallback));
        let tag = merge_content_tag(&candidates);
        let base_name = match tag {
            Some(tag) => sanitize_filename(&format!("[Merged] {game_title} {tag}")),
            None => sanitize_filename(&format!("[Merged] {game_title}")),
        };
        let final_path = distinct_group_output(
            &group_output_dir,
            &base_name,
            options
                .output_format
                .output_extension(options.compress_after),
            &base_id,
            &outputs,
        )?;
        // A prior merged package can itself be an input, and an existing
        // output may be a hard link to any source in this batch. The staged
        // writers cannot detect that relationship after materialization.
        for (path, file, stamp) in &input_guards {
            crate::atomic_file::check_stable_input(path, file, stamp)?;
        }
        ensure_distinct_output(
            inputs.iter().chain(&outputs).map(PathBuf::as_path),
            &final_path,
        )?;

        if options.output_format == MergeFormat::Nsp {
            // Keep the existing full compressed-input preflight. After
            // that, write selected members straight into a single private
            // PFS0 stage, rather than extract, hash, and recopy each NCA.
            let members = plan_direct_merge_members(&candidates, &sources, cancel)?;
            let intermediate = if options.compress_after {
                group_dir.join(format!("{base_name}.nsp"))
            } else {
                final_path.clone()
            };
            let base = 0.20 + 0.80 * group_index as f32 / group_count as f32;
            let span = 0.80 / group_count as f32;
            let assemble = if options.compress_after { 0.5 } else { 1.0 };
            write_direct_merged_nsp(&intermediate, &members, keys, cancel, &mut |fraction| {
                progress(base + span * assemble * fraction);
            })?;
            log(format!(
                "병합 NSP 직접 스트리밍 완료: {base_id} ({}개 엔트리, 콘텐츠 NCA 임시 추출 0개)",
                members.len()
            ));
            if options.compress_after {
                ensure_distinct_output(
                    inputs.iter().chain(&outputs).map(PathBuf::as_path),
                    &final_path,
                )?;
                compress_nsp(
                    &intermediate,
                    &final_path,
                    keys,
                    &options.compression,
                    cancel,
                    &mut |fraction| {
                        progress(
                            base + span * (assemble + (1.0 - assemble) * fraction.clamp(0.0, 0.99)),
                        )
                    },
                    log,
                )?;
            }
            outputs.push(final_path);
            progress(0.20 + 0.80 * (group_index + 1) as f32 / group_count as f32);
            continue;
        }

        if options.output_format == MergeFormat::Xci {
            let preset = game_info_preset_data(resource_dir)?;
            if let Some(members) = plan_direct_xci_members(&candidates, &sources, &preset, cancel)?
            {
                let xci = if options.compress_after {
                    group_dir.join(format!("{base_name}.xci"))
                } else {
                    final_path.clone()
                };
                let base = 0.20 + 0.80 * group_index as f32 / group_count as f32;
                let span = 0.80 / group_count as f32;
                let assemble = if options.compress_after { 0.5 } else { 1.0 };
                write_direct_merged_xci(&xci, &members, &preset, keys, cancel, &mut |fraction| {
                    progress(base + span * assemble * fraction);
                })?;
                let ncz_count = members.iter().filter(|member| member.ncz).count();
                log(format!(
                    "XCI 병합: 원본 패키지 영역 직접 스트리밍 (콘텐츠 NCA 임시 추출 0개, 제목용 Control NCA 임시 {}, NCZ→XCI 직접 {ncz_count}개)",
                    if title_control_staged { 1 } else { 0 }
                ));
                if options.compress_after {
                    ensure_distinct_output(
                        inputs.iter().chain(&outputs).map(PathBuf::as_path),
                        &final_path,
                    )?;
                    compress_xci_verified(
                        &xci,
                        &final_path,
                        keys,
                        &XczOptions {
                            level: options.compression.level,
                            threads: options.compression.threads,
                            block_mode: options.compression.block_mode,
                            long_mode: options.compression.long_mode,
                        },
                        cancel,
                        log,
                    )?;
                }
                outputs.push(final_path);
                progress(0.20 + 0.80 * (group_index + 1) as f32 / group_count as f32);
                continue;
            }
            log("XCI 병합: 미지원 카드 등급/구성으로 기존 병합 경로 사용".to_owned());
        }

        let mut files = Vec::<(String, PathBuf)>::new();
        let mut names = HashSet::<String>::new();
        let mut selected_hashes = BTreeMap::<String, ([u8; 32], u64)>::new();
        for (candidate_index, candidate) in candidates.iter().enumerate() {
            let source = &sources[candidate.source];
            add_named_entry(
                &source.path,
                &source.entries,
                &candidate.cnmt.cnmt_nca_name,
                &group_dir,
                &mut files,
                &mut names,
                cancel,
            )?;
            for content in candidate
                .cnmt
                .contents
                .iter()
                .filter(|content| include_merge_content(candidate, content, &sources))
            {
                let wanted = format!("{}.nca", content.nca_id);
                let key = wanted.to_ascii_lowercase();
                if let Some((prior_hash, prior_size)) = selected_hashes.get(&key) {
                    ensure!(
                        *prior_hash == content.hash && *prior_size == content.size,
                        "서로 다른 CNMT가 같은 콘텐츠에 다른 해시를 요구합니다: {wanted}"
                    );
                } else {
                    selected_hashes.insert(key, (content.hash, content.size));
                }
                if !try_add_content(
                    &wanted,
                    candidate.source,
                    &sources,
                    &group_dir,
                    &mut files,
                    &mut names,
                    &candidate.cnmt.title_id,
                    &content.hash,
                    content.size,
                    keys,
                    cancel,
                )? {
                    bail!("병합 필수 콘텐츠 누락: {wanted}");
                }
            }
            let prefix = candidate.cnmt.title_id[..16.min(candidate.cnmt.title_id.len())]
                .to_ascii_lowercase();
            for entry in source.entries.iter().filter(|e| {
                let n = e.name.to_ascii_lowercase();
                (n.ends_with(".tik") || n.ends_with(".cert")) && n.starts_with(&prefix)
            }) {
                let key = entry.name.to_ascii_lowercase();
                if names.insert(key) {
                    let path = group_dir.join(format!("extra_{candidate_index}_{}", files.len()));
                    materialize_raw(&source.path, entry, &path, cancel)?;
                    files.push((entry.name.clone(), path));
                }
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        // Only unsupported virtual XCI layouts reach this fallback.
        log("XCI 병합: 사용하지 않는 중간 NSP 생성 생략".to_owned());
        let intermediate = group_dir.join(format!("{base_name}.xci"));
        build_merged_xci(
            &intermediate,
            &candidates,
            &files,
            resource_dir,
            prod_keys,
            cancel,
            log,
        )?;
        ensure_distinct_output(
            inputs.iter().chain(&outputs).map(PathBuf::as_path),
            &final_path,
        )?;
        if options.compress_after {
            compress_xci_verified(
                &intermediate,
                &final_path,
                keys,
                &XczOptions {
                    level: options.compression.level,
                    threads: options.compression.threads,
                    block_mode: options.compression.block_mode,
                    long_mode: options.compression.long_mode,
                },
                cancel,
                log,
            )?;
        } else {
            publish_verified_xci(&intermediate, &final_path, cancel)?;
        }
        outputs.push(final_path);
        progress(0.20 + 0.80 * (group_index + 1) as f32 / group_count as f32);
    }
    // A correct merge must never silently publish the other container type.
    // Validate both optimized XCI streaming and the NSP/XCI fallback paths.
    let expected_extension = options
        .output_format
        .output_extension(options.compress_after);
    for path in &outputs {
        ensure!(
            path.extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case(expected_extension)),
            "병합 결과 출력 포맷 불일치: .{} 요청, 실제 {}",
            expected_extension,
            path.display()
        );
    }
    for (path, file, stamp) in &input_guards {
        crate::atomic_file::check_stable_input(path, file, stamp)?;
    }
    progress(1.0);
    Ok(outputs)
}

/// A conservative scheduling hint, not a hard process-memory limit. Inner
/// NCZ codecs already have their own workers and buffers. Raw packages do
/// not need preparation workers at all.
fn merge_preparation_workers(requested: usize, compressed: usize, available: usize) -> usize {
    const MIB: usize = 1024 * 1024;
    let memory_slots = (available.saturating_sub(512 * MIB) / (512 * MIB)).max(1);
    requested
        .max(1)
        .min(compressed.max(1))
        .min(memory_slots)
        .min(8)
}

// Only small compressed portions qualify: decoding twice must not become
// an unbounded CPU or memory cost for a predominantly compressed ROM.
const DIRECT_NCZ_MAX_BYTES: u64 = 32 * 1024 * 1024;
fn direct_ncz_preflight_allowed(decoded: u64, total: u64, available: usize) -> bool {
    decoded == 0
        || (decoded <= DIRECT_NCZ_MAX_BYTES
            && decoded <= total / 8
            && decoded <= (available / 32) as u64)
}

// Avoid a full private NSP on a constrained workspace only when the
// restored payload alone cannot fit under the normal capacity policy.
// Keep normal heavy inputs on the existing staged route (double decoding
// can cost more CPU). Stream buffers are still bounded by the native codec.
const DIRECT_NCZ_PRESSURE_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const DIRECT_NCZ_PRESSURE_MIN_MEMORY: usize = 1024 * 1024 * 1024;

fn direct_ncz_pressure_allowed(
    decoded: u64,
    total: u64,
    available: usize,
    workspace_space: Option<u64>,
) -> bool {
    decoded > 0
        && decoded <= DIRECT_NCZ_PRESSURE_MAX_BYTES
        && available >= DIRECT_NCZ_PRESSURE_MIN_MEMORY
        && workspace_space
            .is_some_and(|space| space < crate::disk_space::required_disk_space(total))
}

// Two real multi-GiB fixtures established the weak-compression tradeoff.
// Restrict the normal-space fast path to substantially incompressible NCZ
// payloads, rather than allowing double decode of every compressed input.
fn direct_ncz_weak_compression_allowed(decoded: u64, encoded: u64, available: usize) -> bool {
    (256 * 1024 * 1024..=DIRECT_NCZ_PRESSURE_MAX_BYTES).contains(&decoded)
        && available >= DIRECT_NCZ_PRESSURE_MIN_MEMORY
        && u128::from(encoded) * 10 >= u128::from(decoded) * 9
}

// Ticket-bearing inputs need an exact proof, with a separately bounded
// double-decode budget. Do not enable this path in baseline comparisons.
const DIRECT_TICKETED_NCZ_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;
fn direct_ticketed_ncz_allowed(
    decoded: u64,
    encoded: u64,
    total: u64,
    available: usize,
    space: Option<u64>,
) -> bool {
    decoded != 0
        && decoded <= DIRECT_TICKETED_NCZ_MAX_BYTES
        && available >= DIRECT_NCZ_PRESSURE_MIN_MEMORY
        && (direct_ncz_preflight_allowed(decoded, total, available)
            || space.is_some_and(|space| space < crate::disk_space::required_disk_space(total))
            || (decoded >= 256 * 1024 * 1024 && u128::from(encoded) * 4 >= u128::from(decoded) * 3))
}

#[cfg(test)]
fn verify_direct_ticketless_nsz(
    input: &Path,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
) -> Result<bool> {
    verify_direct_nsz_with_space(input, hactool, prod_keys, cancel, None, false)
}

/// Verify every member before allowing direct merge, without building an
/// intermediate NSP. Ticket-bearing packages qualify only on complete,
/// exact CNMT coverage and readable headers. Historical matches and
/// unsupported metadata retain the established staged repair path.
fn verify_direct_nsz_with_space(
    input: &Path,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    workspace_space: Option<u64>,
    allow_weak_compression: bool,
) -> Result<bool> {
    use crate::formats::{
        name::{ends_with_ascii_case, filename_collision_key, validate_container_filename},
        ncz_stream::{prepare_ncz_region_with_cancel, restore_prepared_ncz_region},
    };
    use crate::ops::ncz_integrity::{NczPreflightCache, NczVerification, expected_ncas};

    crate::cancel_io::check(cancel)?;
    let mut file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let entries = container::list_entries(input, false)?;
    let ticketed = entries
        .iter()
        .any(|entry| ends_with_ascii_case(&entry.name, ".tik"));
    // Compatibility/baseline calls retain the previous ticket policy.
    if ticketed && !allow_weak_compression {
        return Ok(false);
    }
    let Ok(keys) = KeySet::load(prod_keys, None) else {
        return Ok(false);
    };

    let available = crate::memory_budget::available_memory_bytes();
    let max_decoded = if ticketed {
        DIRECT_TICKETED_NCZ_MAX_BYTES
    } else {
        DIRECT_NCZ_PRESSURE_MAX_BYTES
    };
    let mut cache = NczPreflightCache::new(available);
    let mut names = HashSet::new();
    let mut planned = Vec::with_capacity(entries.len());
    let mut decoded_ncz = 0u64;
    let mut encoded_ncz = 0u64;
    let mut total = 0u64;
    let mut largest_raw = 0u64;
    for (i, entry) in entries.iter().enumerate() {
        crate::cancel_io::check(cancel)?;
        let (name, size) = if ends_with_ascii_case(&entry.name, ".ncz") {
            let prepared =
                prepare_ncz_region_with_cancel(&mut file, entry.offset, entry.size, cancel)?;
            let size = prepared.size();
            decoded_ncz = decoded_ncz
                .checked_add(size)
                .context("NCZ merge preflight size overflow")?;
            encoded_ncz = encoded_ncz
                .checked_add(entry.size)
                .context("Encoded NCZ size overflow")?;
            let exceeds_small =
                decoded_ncz > DIRECT_NCZ_MAX_BYTES || decoded_ncz > (available / 32) as u64;
            // A workspace capacity query does not authorize allocation of
            // the whole payload; it only permits bounded streaming later.
            if exceeds_small
                && ((!allow_weak_compression && workspace_space.is_none())
                    || available < DIRECT_NCZ_PRESSURE_MIN_MEMORY
                    || decoded_ncz > max_decoded)
            {
                return Ok(false);
            }
            cache.retain(i, prepared);
            let (stem, _) = entry.name.rsplit_once('.').context("Missing NCZ suffix")?;
            (format!("{stem}.nca"), size)
        } else {
            largest_raw = largest_raw.max(entry.size);
            (entry.name.clone(), entry.size)
        };
        validate_container_filename(&name)?;
        ensure!(
            names.insert(filename_collision_key(&name)),
            "Duplicate restored NSP member: {name}"
        );
        total = total
            .checked_add(size)
            .context("Merge preflight total overflow")?;
        planned.push(size);
    }
    if ticketed {
        if !direct_ticketed_ncz_allowed(decoded_ncz, encoded_ncz, total, available, workspace_space)
        {
            return Ok(false);
        }
    } else if !direct_ncz_preflight_allowed(decoded_ncz, total, available)
        && !direct_ncz_pressure_allowed(decoded_ncz, total, available, workspace_space)
        && !(allow_weak_compression
            && direct_ncz_weak_compression_allowed(decoded_ncz, encoded_ncz, available))
    {
        return Ok(false);
    }

    // Mixed NCZ input must have fully readable native metadata. Otherwise
    // retain the original repair/retry path, not a partially known map.
    let expected = if decoded_ncz != 0 {
        let Ok(metadata_keys) = KeySet::load_with_local_title_keys(prod_keys) else {
            return Ok(false);
        };
        let mut cnmts = Vec::new();
        for entry in entries
            .iter()
            .filter(|entry| cnmt::is_cnmt_container_entry(&entry.name))
        {
            match cnmt::read_cnmt_from_container_entry(input, entry, &metadata_keys, cancel) {
                Ok(info) => cnmts.push(info),
                Err(_) => {
                    crate::cancel_io::check(cancel)?;
                    return Ok(false);
                }
            }
        }
        if ticketed
            && cnmts.iter().any(|cnmt| {
                cnmt.contents
                    .iter()
                    .any(|record| record.size == 0 || record.hash == [0; 32])
            })
        {
            return Ok(false);
        }
        expected_ncas(&cnmts)?
    } else {
        discover_expected_ncas(input, hactool, prod_keys, cancel, &mut |_| {})?
    };
    if expected.is_empty()
        || (ticketed
            && expected
                .keys()
                .any(|name| !names.contains(&filename_collision_key(name))))
    {
        return Ok(false);
    }

    let mut scratch =
        crate::memory_budget::try_zeroed::<u8>(largest_raw.clamp(1, 2 * 1024 * 1024) as usize)?;
    // Exact-only hashing avoids speculative historical header candidates
    // on the ticketed preflight. The final writer still verifies every
    // selected member; no persistent verification token is introduced.
    let verify_keys = (!ticketed).then_some(&keys);
    let mut exact_count = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        crate::cancel_io::check(cancel)?;
        let lower = entry.name.to_ascii_lowercase();
        let compressed = lower.strip_suffix(".ncz");
        let canonical = compressed.map(|stem| format!("{stem}.nca"));
        let record = expected.get(canonical.as_deref().unwrap_or(&lower));
        if ticketed {
            // Decline unreferenced content NCAs and unknown metadata.
            // The native parser has already read every actual CNMT.
            if record.is_none()
                && (compressed.is_some() || lower.ends_with(".nca"))
                && !cnmt::is_cnmt_container_entry(&entry.name)
            {
                return Ok(false);
            }
            // Staged repair validates referenced headers even when an
            // exact digest was proven. Keep that eligibility requirement.
            if record.is_some() {
                use crate::formats::nca::{NCA_XTS_HEADER_SIZE, decrypt_header};
                if entry.size < NCA_XTS_HEADER_SIZE as u64 {
                    return Ok(false);
                }
                let mut header = [0u8; NCA_XTS_HEADER_SIZE];
                let mut reader = crate::cancel_io::CancelIo::new(&mut file, cancel);
                reader.seek(std::io::SeekFrom::Start(entry.offset))?;
                reader.read_exact(&mut header)?;
                if decrypt_header(&header, &keys).is_err() {
                    return Ok(false);
                }
            }
        }
        if compressed.is_some() {
            let prepared = match cache.take(i) {
                Some(prepared) => prepared,
                None => {
                    prepare_ncz_region_with_cancel(&mut file, entry.offset, entry.size, cancel)?
                }
            };
            let size = prepared.size();
            ensure!(size == planned[i], "NCZ preflight extent changed");
            if let Some(record) = record {
                // Hash the decoded payload as a bounded stream. No whole
                // NCA allocation or second memory scan is needed. A
                // mismatch retains the existing full repair path.
                let proof =
                    verify_prepared_ncz_readonly(&mut file, prepared, record, verify_keys, cancel)?;
                if proof.is_none() || (ticketed && proof != Some(NczVerification::Exact)) {
                    crate::cancel_io::check(cancel)?;
                    return Ok(false);
                }
                exact_count += usize::from(proof == Some(NczVerification::Exact));
            } else {
                let written = restore_prepared_ncz_region(
                    &mut file,
                    prepared,
                    &mut std::io::sink(),
                    cancel,
                    |_, _| {},
                )?;
                ensure!(written == size, "Unknown NCZ preflight length mismatch");
            }
        } else if let Some(record) = record {
            match verify_raw_member_region(
                &mut file,
                entry.offset,
                entry.size,
                record,
                verify_keys,
                &mut scratch,
                cancel,
            ) {
                Ok(proof) => exact_count += usize::from(proof == NczVerification::Exact),
                Err(error) if ticketed && crate::integrity::is_mismatch(&error) => {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        } else {
            copy_plain_region(
                &mut file,
                entry.offset,
                entry.size,
                &mut std::io::sink(),
                &mut scratch,
                cancel,
            )?;
        }
    }
    crate::atomic_file::check_stable_input(input, &file, &stamp)?;
    crate::cancel_io::check(cancel)?;
    Ok(!ticketed || exact_count == expected.len())
}

fn prepare_merge_inputs(
    inputs: &[PathBuf],
    temp_root: &Path,
    threads: usize,
    direct_nsz_keys: Option<&KeySet>,
    verification_tools: Option<(&Path, &Path)>,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(String),
) -> Result<Vec<(PathBuf, PathBuf)>> {
    prepare_merge_inputs_with_policy(
        inputs,
        temp_root,
        threads,
        direct_nsz_keys,
        verification_tools,
        cancel,
        log,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_merge_inputs_with_policy(
    inputs: &[PathBuf],
    temp_root: &Path,
    threads: usize,
    direct_nsz_keys: Option<&KeySet>,
    verification_tools: Option<(&Path, &Path)>,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(String),
    allow_weak_compression: bool,
) -> Result<Vec<(PathBuf, PathBuf)>> {
    // A repeated literal input path is one preparation job. Preserve the
    // original ordering and multiplicity for downstream metadata selection,
    // but do not decode or stage the same large package twice. No alias or
    // canonical-path inference: distinct paths still get independently
    // validated, and merge_packages retains its original source guards.
    let mut jobs = Vec::with_capacity(inputs.len());
    let mut seen = BTreeMap::new();
    let mut mapping = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.iter().enumerate() {
        crate::cancel_io::check(cancel)?;
        let job = *seen.entry(input.as_os_str()).or_insert_with(|| {
            let job = jobs.len();
            jobs.push((index, input));
            job
        });
        mapping.push(job);
    }
    let compressed_count = jobs
        .iter()
        .filter(|(_, path)| {
            path.extension()
                .and_then(|value| value.to_str())
                .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "nsz" | "xcz"))
        })
        .count();
    if compressed_count == 0 {
        return Ok(inputs
            .iter()
            .cloned()
            .map(|path| (path.clone(), path))
            .collect());
    }

    let worker_count = merge_preparation_workers(
        threads,
        compressed_count,
        crate::memory_budget::available_memory_bytes(),
    );
    log(format!(
        "압축 파일 사전 해제: {compressed_count}개 (스레드: {worker_count})"
    ));
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .build()
        .context("병합 압축 해제 스레드 풀 생성 실패")?;

    let results = pool.install(|| {
        jobs.par_iter()
            .map(|&(index, input)| -> Result<(PathBuf, PathBuf)> {
                if cancel.load(Ordering::Relaxed) {
                    bail!("작업이 중단되었습니다");
                }
                let ext = input
                    .extension()
                    .and_then(|value| value.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match ext.as_str() {
                    "nsz" => {
                        if direct_nsz_keys.is_some_and(|keys| {
                            native_compressed_cnmts_readable(input, keys, cancel)
                        }) {
                            return Ok((input.clone(), input.clone()));
                        }
                        if direct_nsz_keys.is_none()
                            && let Some((hactool, prod_keys)) = verification_tools
                            && verify_direct_nsz_with_space(
                                input,
                                hactool,
                                prod_keys,
                                cancel,
                                crate::disk_space::available_disk_bytes(temp_root)
                                    .ok()
                                    .flatten(),
                                allow_weak_compression,
                            )?
                        {
                            return Ok((input.clone(), input.clone()));
                        }
                        let output = temp_root.join(format!("prepared_{index}.nsp"));
                        if let Some((hactool, prod_keys)) = verification_tools {
                            decompress_nsz_repaired(
                                input,
                                &output,
                                hactool,
                                prod_keys,
                                cancel,
                                &mut |_| {},
                                &mut |_| {},
                            )?;
                        } else {
                            decompress_nsz(input, &output, cancel, &mut |_| {}, &mut |_| {})?;
                        }
                        Ok((input.clone(), output))
                    }
                    "xcz" => {
                        if direct_nsz_keys.is_some_and(|keys| {
                            native_compressed_cnmts_readable(input, keys, cancel)
                        }) {
                            return Ok((input.clone(), input.clone()));
                        }
                        let output = temp_root.join(format!("prepared_{index}.xci"));
                        if let Some((hactool, prod_keys)) = verification_tools {
                            decompress_xcz_repaired(
                                input,
                                &output,
                                hactool,
                                prod_keys,
                                cancel,
                                &mut |_| {},
                                &mut |_| {},
                            )?;
                        } else {
                            decompress_xcz(input, &output, cancel, &mut |_| {}, &mut |_| {})?;
                        }
                        Ok((input.clone(), output))
                    }
                    _ => Ok((input.clone(), input.clone())),
                }
            })
            .collect::<Vec<_>>()
    });

    let mut prepared = Vec::with_capacity(results.len());
    for result in results {
        let (original, path) = result?;
        if original != path {
            log(format!(
                "압축 해제 완료: {} → {}",
                original
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("input"),
                path.file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("prepared")
            ));
        } else if original
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("nsz") || ext.eq_ignore_ascii_case("xcz"))
        {
            let mode = if direct_nsz_keys.is_some() {
                "XCI direct input"
            } else {
                "Verified NSZ"
            };
            log(format!(
                "{mode}: 원본 컨테이너 직접 사용 (전체 NSP/XCI 사전 해제 없음): {}",
                original.display()
            ));
        }
        prepared.push((original, path));
    }
    crate::cancel_io::check(cancel)?;
    Ok(mapping
        .into_iter()
        .map(|job| prepared[job].clone())
        .collect())
}

/// Use the original NSZ/XCZ package only when *all* CNMT sections can be
/// read natively from its bounded PFS0/HFS0 regions. Compressed CNMT NCZ is
/// reconstructed in bounded memory; oversized/unknown layouts retain the
/// established decompression + repair path.
/// Never mutate the original compressed input.
fn native_compressed_cnmts_readable(input: &Path, keys: &KeySet, cancel: &AtomicBool) -> bool {
    if cancel.load(Ordering::Relaxed) {
        return false;
    }
    let Ok(entries) = container::list_entries(input, true) else {
        return false;
    };
    let mut count = 0usize;
    let mut names = HashSet::<String>::new();
    for entry in &entries {
        if !cnmt::is_cnmt_container_entry(&entry.name) {
            continue;
        }
        let parsed = cnmt::read_cnmt_from_container_entry(input, entry, keys, cancel);
        let Ok(info) = parsed else {
            return false;
        };
        // Reject ambiguous duplicate .cnmt.nca and .cnmt.ncz entries. Both
        // would map to the same output XCI filename.
        if !names.insert(info.cnmt_nca_name.to_ascii_lowercase()) {
            return false;
        }
        count += 1;
    }
    count != 0
}

/// Read a Control NCA directly from its byte range in NSP/XCI/NSZ. For
/// supported RomFS, the title is available without any intermediate .nca.
/// Unsupported/NCZ layouts keep the preexisting title-extraction fallback.
fn try_title_from_native_region(
    source: &SourceInfo,
    entry: &ContainerEntry,
    output_dir: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<Option<String>> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    native_fs::unpack_nca_region(
        &source.path,
        entry.offset,
        entry.size,
        output_dir,
        keys,
        cancel,
    )?;
    let nacp = walkdir::WalkDir::new(output_dir.join("romfs"))
        .into_iter()
        .filter_map(|result| result.ok())
        .find(|entry| {
            entry.file_type().is_file()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case("control.nacp"))
        })
        .map(|entry| entry.into_path());
    match nacp {
        Some(path) => Ok(fs::read(path).ok().and_then(|data| parse_nacp_title(&data))),
        None => Ok(None),
    }
}

/// Inspect a single bounded PFS0/HFS0 entry before selecting it for direct
/// output. The source remains opened read-only; a compressed NCZ's declared
/// size is reconstructed from its bounded header, not guessed from its name.
fn make_direct_merge_member(
    name: &str,
    source: &SourceInfo,
    entry: &ContainerEntry,
    authenticated: Option<AuthenticatedMergeContent>,
) -> Result<DirectMergeMember> {
    let metadata = fs::symlink_metadata(&source.path)?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "병합 입력 파일 형식이 비정상입니다: {}",
        source.path.display()
    );
    ensure!(
        entry
            .offset
            .checked_add(entry.size)
            .is_some_and(|end| end <= metadata.len()),
        "병합 원본 파일 범위 초과: {}",
        entry.name
    );
    let ncz = entry.name.to_ascii_lowercase().ends_with(".ncz");
    let decoded_len = if ncz {
        let mut file = BufReader::new(File::open(&source.path)?);
        reconstructed_nca_size(&mut file, entry.offset, entry.size)?
    } else {
        entry.size
    };
    Ok(DirectMergeMember {
        name: name.to_owned(),
        path: source.path.clone(),
        offset: entry.offset,
        encoded_len: entry.size,
        decoded_len,
        ncz,
        authenticated,
    })
}

/// Lookup the first matching physical entry, exactly as the legacy
/// linear resolver does. Never silently prefer .nca over an earlier .ncz.
struct MergeEntryIndex<'a> {
    entries: &'a [ContainerEntry],
    names: std::collections::HashMap<String, usize>,
}

impl<'a> MergeEntryIndex<'a> {
    fn new(entries: &'a [ContainerEntry], cancel: &AtomicBool) -> Result<Self> {
        let mut names = std::collections::HashMap::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            crate::cancel_io::check(cancel)?;
            names.entry(entry.name.to_ascii_lowercase()).or_insert(i);
        }
        Ok(Self { entries, names })
    }

    fn resolve(&self, wanted: &str) -> Option<&'a ContainerEntry> {
        let ncz = format!("{}.ncz", wanted.strip_suffix(".nca").unwrap_or(wanted));
        let raw = self.names.get(&wanted.to_ascii_lowercase());
        let compressed = self.names.get(&ncz.to_ascii_lowercase());
        raw.into_iter()
            .chain(compressed)
            .min()
            .map(|&i| &self.entries[i])
    }
}

/// Collect precisely the members chosen by the existing CNMT precedence
/// algorithm without materializing any of the NCA/NCZ content. Same-named
/// NCAs referenced with contradictory CNMT sizes/hashes are rejected.
fn plan_direct_merge_members(
    candidates: &[Candidate],
    sources: &[SourceInfo],
    cancel: &AtomicBool,
) -> Result<Vec<DirectMergeMember>> {
    let indexes = sources
        .iter()
        .map(|source| MergeEntryIndex::new(&source.entries, cancel))
        .collect::<Result<Vec<_>>>()?;
    let mut planned = BTreeMap::<String, DirectMergeMember>::new();
    for candidate in candidates {
        ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
        let own = &sources[candidate.source];
        let name = &candidate.cnmt.cnmt_nca_name;
        let lower = name.to_ascii_lowercase();
        if let std::collections::btree_map::Entry::Vacant(slot) = planned.entry(lower) {
            let entry = indexes[candidate.source]
                .resolve(name)
                .with_context(|| format!("병합 필수 CNMT NCA 누락: {name}"))?;
            slot.insert(make_direct_merge_member(name, own, entry, None)?);
        }
        for content in candidate.cnmt.contents.iter().filter(|content| {
            !may_omit_merge_delta(candidate, content, sources) || {
                let wanted = format!("{}.nca", content.nca_id);
                indexes.iter().any(|index| index.resolve(&wanted).is_some())
            }
        }) {
            let name = format!("{}.nca", content.nca_id);
            let lower = name.to_ascii_lowercase();
            if let Some(prior) = planned.get(&lower) {
                ensure!(
                    prior.decoded_len == content.size
                        && prior
                            .authenticated
                            .as_ref()
                            .is_some_and(|verified| verified.sha256 == content.hash),
                    "CNMT references conflicting content NCA: {name}"
                );
                continue;
            }
            let preferred = std::iter::once(candidate.source)
                .chain((0..sources.len()).filter(|&index| index != candidate.source));
            let (source, entry) = preferred
                .filter_map(|i| indexes[i].resolve(&name).map(|entry| (&sources[i], entry)))
                .next()
                .with_context(|| format!("병합 필수 콘텐츠 누락: {name}"))?;
            let member = make_direct_merge_member(
                &name,
                source,
                entry,
                Some(AuthenticatedMergeContent {
                    sha256: content.hash,
                    title_id: candidate.cnmt.title_id.clone(),
                }),
            )?;
            ensure!(
                member.decoded_len == content.size,
                "CNMT NCA length mismatch: {name}"
            );
            planned.insert(lower, member);
        }
        let tid = candidate.cnmt.title_id.to_ascii_lowercase();
        let prefix = &tid[..16.min(tid.len())];
        for entry in own.entries.iter().filter(|entry| {
            let lower = entry.name.to_ascii_lowercase();
            (lower.ends_with(".tik") || lower.ends_with(".cert")) && lower.starts_with(prefix)
        }) {
            let lower = entry.name.to_ascii_lowercase();
            if let std::collections::btree_map::Entry::Vacant(slot) = planned.entry(lower) {
                slot.insert(make_direct_merge_member(&entry.name, own, entry, None)?);
            }
        }
    }
    Ok(planned.into_values().collect())
}

fn plan_direct_xci_members(
    candidates: &[Candidate],
    sources: &[SourceInfo],
    preset: &[u8],
    cancel: &AtomicBool,
) -> Result<Option<Vec<DirectMergeMember>>> {
    let members = plan_direct_merge_members(candidates, sources, cancel)?;
    let virtual_sources = members
        .iter()
        .map(|member| (member.name.clone(), member.decoded_len))
        .collect::<Vec<_>>();
    if !native_xci::supports_virtual_sources(&virtual_sources, preset)? {
        return Ok(None);
    }
    Ok(Some(members))
}

/// Hold one stable handle per selected source and reuse one raw copy buffer
/// for the entire group. Both package writers share the same digest,
/// historical-header, cancellation and progress rules.
struct DirectMergeIo<'a> {
    inputs: BTreeMap<&'a Path, (File, crate::atomic_file::SourceStamp)>,
    scratch: Vec<u8>,
    total: u64,
    done: u64,
    remaining: usize,
}

impl<'a> DirectMergeIo<'a> {
    fn new(members: &'a [DirectMergeMember], output: &Path, cancel: &AtomicBool) -> Result<Self> {
        let mut inputs = BTreeMap::new();
        let mut total = 0u64;
        let mut max_raw = 0u64;
        for member in members {
            crate::cancel_io::check(cancel)?;
            if let std::collections::btree_map::Entry::Vacant(slot) =
                inputs.entry(member.path.as_path())
            {
                let file = crate::atomic_file::open_stable_input(&member.path)?;
                let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
                slot.insert((file, stamp));
            }
            let (_, stamp) = &inputs[member.path.as_path()];
            ensure!(
                member
                    .offset
                    .checked_add(member.encoded_len)
                    .is_some_and(|end| end <= stamp.length),
                "Merge member exceeds stable source extent"
            );
            if !member.ncz {
                ensure!(
                    member.encoded_len == member.decoded_len,
                    "Invalid raw merge extent"
                );
                max_raw = max_raw.max(member.decoded_len);
            }
            total = total
                .checked_add(member.decoded_len)
                .context("Merge payload length overflow")?;
        }
        ensure_distinct_output(inputs.keys().copied(), output)?;
        Ok(Self {
            inputs,
            scratch: crate::memory_budget::try_zeroed::<u8>(
                max_raw.clamp(1, 2 * 1024 * 1024) as usize
            )?,
            total,
            done: 0,
            remaining: members.len(),
        })
    }

    fn write_member<W: Read + Write + Seek + std::borrow::BorrowMut<File>>(
        &mut self,
        member: &DirectMergeMember,
        out: &mut BufWriter<W>,
        output: &Path,
        keys: &KeySet,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(f32),
    ) -> Result<()> {
        crate::cancel_io::check(cancel)?;
        let (input, stamp) = self
            .inputs
            .get_mut(member.path.as_path())
            .context("Missing merge source")?;
        let expected = member.authenticated.as_ref().map(|record| ExpectedNca {
            hash: record.sha256,
            size: member.decoded_len,
            title_id: Some(record.title_id.clone()),
        });
        let base = self.done;
        let total = self.total.max(1);
        // NCZ reconstruction reports body bytes, not its copied 0x4000
        // header. Include that header in the logical member progress.
        let mut report = |current: u64, body: u64| {
            let header = member.decoded_len.saturating_sub(body);
            let current = header.saturating_add(current).min(member.decoded_len);
            progress(((base + current) as f64 / total as f64 * 0.99) as f32);
        };
        if member.ncz {
            let prepared =
                prepare_ncz_region_with_cancel(input, member.offset, member.encoded_len, cancel)?;
            let (written, _) = restore_verified_ncz_to_stage(
                input,
                prepared,
                out,
                expected.as_ref(),
                Some(keys),
                cancel,
                &mut report,
            )
            .with_context(|| format!("Merge NCZ verification failed: {}", member.name))?;
            ensure!(
                written == member.decoded_len,
                "Merge NCZ length mismatch: {}",
                member.name
            );
        } else {
            copy_raw_member_verified_with_progress(
                input,
                member.offset,
                member.decoded_len,
                out,
                expected.as_ref(),
                Some(keys),
                &mut self.scratch,
                cancel,
                &mut report,
            )?;
        }
        self.done = self
            .done
            .checked_add(member.decoded_len)
            .context("Merge progress overflow")?;
        self.remaining = self
            .remaining
            .checked_sub(1)
            .context("Merge member count mismatch")?;
        crate::atomic_file::check_stable_input(&member.path, input, stamp)?;
        progress((self.done as f64 / total as f64 * 0.99) as f32);
        crate::cancel_io::check(cancel)?;
        if self.remaining == 0 {
            for (path, (file, stamp)) in &self.inputs {
                crate::atomic_file::check_stable_input(path, file, stamp)?;
            }
            ensure_distinct_output(self.inputs.keys().copied(), output)?;
        }
        Ok(())
    }
}

/// Preserve the previous NSP member ordering, with one transactional stage.
fn write_direct_merged_nsp(
    output: &Path,
    members: &[DirectMergeMember],
    keys: &KeySet,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
) -> Result<()> {
    let mut ordered: Vec<_> = members.iter().collect();
    ordered.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<_> = ordered.iter().map(|member| member.name.clone()).collect();
    let sizes: Vec<_> = ordered.iter().map(|member| member.decoded_len).collect();
    let mut io = DirectMergeIo::new(members, output, cancel)?;
    build_from_sized_streams(&names, &sizes, output, cancel, |index, out| {
        io.write_member(ordered[index], out, output, keys, cancel, progress)
    })?;
    progress(1.0);
    Ok(())
}

/// Build and verify the XCI in a private stage on its destination volume.
/// HFS0 hashes are calculated only after each full NCA digest is checked.
fn write_direct_merged_xci(
    output: &Path,
    members: &[DirectMergeMember],
    preset: &[u8],
    keys: &KeySet,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
) -> Result<()> {
    let virtual_sources = members
        .iter()
        .map(|member| (member.name.clone(), member.decoded_len))
        .collect::<Vec<_>>();
    let expected_ncas = virtual_sources
        .iter()
        .filter(|(name, _)| name.to_ascii_lowercase().ends_with(".nca"))
        .cloned()
        .collect::<Vec<_>>();
    let mut io = DirectMergeIo::new(members, output, cancel)?;
    ensure!(
        build_xci_virtual_verified(
            output,
            &expected_ncas,
            &virtual_sources,
            preset,
            cancel,
            |index, out, _staged| {
                // The shared writer already copies bounded large chunks.
                // Avoid another heap buffer and preserve the HFS0 cursor.
                let mut writer = BufWriter::with_capacity(0, out);
                io.write_member(&members[index], &mut writer, output, keys, cancel, progress)?;
                writer.flush()?;
                Ok(())
            },
        )?,
        "Native XCI merge was rejected after the supported-layout planning gate"
    );
    progress(1.0);
    Ok(())
}

fn build_merged_xci(
    output: &Path,
    candidates: &[Candidate],
    files: &[(String, PathBuf)],
    resource_dir: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(String),
) -> Result<()> {
    let file_map = files
        .iter()
        .map(|(name, path)| (name.to_ascii_lowercase(), (name, path)))
        .collect::<BTreeMap<_, _>>();
    let mut placed = HashSet::<String>::new();
    let mut planned = Vec::<(String, String, PathBuf)>::new();
    for candidate in candidates {
        let partition = partition_for_meta(candidate.cnmt.meta_type);
        let mut required = candidate.cnmt.required_nca_names();
        let tid_prefix =
            candidate.cnmt.title_id[..16.min(candidate.cnmt.title_id.len())].to_ascii_lowercase();
        required.extend(files.iter().filter_map(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            ((lower.ends_with(".tik") || lower.ends_with(".cert"))
                && lower.starts_with(&tid_prefix))
            .then(|| name.clone())
        }));

        for wanted in required {
            let lower = wanted.to_ascii_lowercase();
            let Some((actual_name, source)) = file_map.get(&lower) else {
                bail!("XCI 파티션 구성에 필요한 파일이 없습니다: {wanted}");
            };
            let placement_key = format!("{partition}|{lower}");
            if !placed.insert(placement_key) {
                continue;
            }
            planned.push((
                partition.to_owned(),
                (*actual_name).clone(),
                (*source).clone(),
            ));
        }
    }

    if !planned
        .iter()
        .any(|(partition, _, _)| partition == "secure")
    {
        bail!("XCI secure 파티션이 비었습니다");
    }

    let preset_data = game_info_preset_data(resource_dir)?;
    let expected_ncas = files
        .iter()
        .filter(|(name, _)| name.to_ascii_lowercase().ends_with(".nca"))
        .map(|(name, path)| Ok((name.clone(), fs::metadata(path)?.len())))
        .collect::<Result<Vec<_>>>()?;
    if planned
        .iter()
        .all(|(partition, _, _)| partition == "secure")
    {
        let direct_sources = planned
            .iter()
            .map(|(_, name, path)| {
                Ok(XciSource {
                    name: name.clone(),
                    path: path.clone(),
                    offset: 0,
                    length: fs::metadata(path)?.len(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if build_xci_native_sources_verified(
            output,
            &expected_ncas,
            &direct_sources,
            &preset_data,
            cancel,
        )? {
            log("XCI 병합: Rust 네이티브 빌더 (원본 NCA 직접 스트리밍)".to_owned());
            log(format!("XCI 생성 완료: {}", output.display()));
            return Ok(());
        }
        bail!("지원하지 않는 XCI 프리셋 또는 카드 용량입니다. 기존 출력은 유지됩니다.");
    }
    // Multi-partition cards also use the native staged writer in every
    // profile. The historical external builder is no longer required.
    let temp = crate::workspace::temp_workspace("nsrp_merge_xci_")?;
    let work_root = temp.path().join("work");
    for partition in ["secure", "update", "normal"] {
        fs::create_dir_all(work_root.join(partition))?;
    }
    for (partition, name, source) in &planned {
        ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
        let target = work_root.join(partition).join(name);
        if fs::hard_link(source, &target).is_err() {
            fs::copy(source, &target)?;
        }
    }
    build_xci_auto_verified(
        output,
        &expected_ncas,
        &work_root,
        temp.path(),
        resource_dir,
        prod_keys,
        &preset_data,
        cancel,
    )?;
    log("XCI 병합: Rust 네이티브 빌더 사용".to_owned());
    log(format!("XCI 생성 완료: {}", output.display()));
    Ok(())
}

fn strip_bracket_tags(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut depth = 0usize;
    for ch in value.chars() {
        match ch {
            '[' => depth += 1,
            ']' if depth > 0 => depth -= 1,
            _ if depth == 0 => output.push(ch),
            _ => {}
        }
    }
    output.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn merge_content_tag(candidates: &[Candidate]) -> Option<String> {
    let has_base = candidates
        .iter()
        .any(|candidate| candidate.cnmt.meta_type == ContentMetaType::Base);
    let update_version = candidates
        .iter()
        .filter(|candidate| candidate.cnmt.meta_type == ContentMetaType::Update)
        .map(|candidate| candidate.cnmt.version)
        .max();
    let dlc_count = candidates
        .iter()
        .filter(|candidate| candidate.cnmt.meta_type == ContentMetaType::Dlc)
        .count();
    let mut parts = Vec::new();
    if has_base {
        parts.push("B".to_owned());
    }
    if let Some(version) = update_version {
        parts.push(format!("U{version}"));
    }
    if dlc_count > 0 {
        parts.push(format!("{dlc_count}DLC"));
    }
    (!parts.is_empty()).then(|| format!("[{}]", parts.join("+")))
}

fn partition_for_meta(meta_type: ContentMetaType) -> &'static str {
    // Game content belongs in the secure partition. XCI's update partition is
    // reserved for game-card system-update data; placing title Update/DLC there
    // makes NSRP and standard readers intentionally skip that content.
    let _ = meta_type;
    "secure"
}

fn has_multiple_sources(candidates: &[Candidate]) -> bool {
    candidates.first().is_some_and(|first| {
        candidates
            .iter()
            .any(|candidate| candidate.source != first.source)
    })
}

fn add_named_entry(
    source_path: &Path,
    entries: &[ContainerEntry],
    wanted: &str,
    dir: &Path,
    files: &mut Vec<(String, PathBuf)>,
    names: &mut HashSet<String>,
    cancel: &AtomicBool,
) -> Result<()> {
    let entry = entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(wanted))
        .with_context(|| format!("필수 엔트리 누락: {wanted}"))?;
    let key = wanted.to_ascii_lowercase();
    if names.insert(key) {
        let path = dir.join(format!("item_{}", files.len()));
        materialize_entry(source_path, entry, &path, cancel)?;
        files.push((wanted.to_owned(), path));
    }
    Ok(())
}

fn try_add_content(
    wanted: &str,
    preferred: usize,
    sources: &[SourceInfo],
    dir: &Path,
    files: &mut Vec<(String, PathBuf)>,
    names: &mut HashSet<String>,
    title_id: &str,
    expected_hash: &[u8; 32],
    expected_size: u64,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<bool> {
    if names.contains(&wanted.to_ascii_lowercase()) {
        return Ok(true);
    }
    let order = std::iter::once(preferred).chain((0..sources.len()).filter(|&i| i != preferred));
    for index in order {
        if let Some(entry) = resolve_content_entry(&sources[index].entries, wanted) {
            let path = dir.join(format!("item_{}", files.len()));
            if entry.name.to_ascii_lowercase().ends_with(".ncz") {
                crate::ops::ncz_integrity::materialize_entry_verified(
                    &sources[index].path,
                    entry,
                    &path,
                    Some(&ExpectedNca {
                        hash: *expected_hash,
                        size: expected_size,
                        title_id: Some(title_id.to_owned()),
                    }),
                    Some(keys),
                    cancel,
                )
                .with_context(|| format!("Merge NCZ verification failed: {wanted}"))?;
            } else {
                materialize_entry(&sources[index].path, entry, &path, cancel)?;
                verify_fallback_merge_content(
                    &path,
                    wanted,
                    title_id,
                    expected_hash,
                    expected_size,
                    keys,
                    cancel,
                )?;
            }
            names.insert(wanted.to_ascii_lowercase());
            files.push((wanted.to_owned(), path));
            return Ok(true);
        }
    }
    Ok(false)
}

/// The fallback NSP/XCI assembler must perform the same authentication as the
/// direct XCI writer. A legacy rights-free header may be authenticated
/// virtually against its original retail CNMT SHA but must not be rewritten.
fn verify_fallback_merge_content(
    path: &Path,
    name: &str,
    title_id: &str,
    expected_hash: &[u8; 32],
    expected_size: u64,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<()> {
    let len = fs::metadata(path)?.len();
    ensure!(len == expected_size, "병합 NCA 크기 불일치: {name}");
    let mut reader = BufReader::with_capacity(1024 * 1024, File::open(path)?);
    let mut remaining = len;
    let mut digest = Sha256::new();
    let mut scratch = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
        let take = remaining.min(scratch.len() as u64) as usize;
        reader.read_exact(&mut scratch[..take])?;
        digest.update(&scratch[..take]);
        remaining -= take as u64;
    }
    ensure!(
        digest.finalize().as_slice() == expected_hash
            || validate_legacy_ticketless_nca_region_for_hash(
                path,
                0,
                len,
                title_id,
                expected_hash,
                keys,
                cancel,
            )?,
        "병합 NCA CNMT SHA 불일치: {name}"
    );
    Ok(())
}

fn materialize_entry(
    input: &Path,
    entry: &ContainerEntry,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    crate::ops::ncz_integrity::materialize_entry_verified(input, entry, output, None, None, cancel)
        .map(|_| ())
}

fn materialize_raw(
    input: &Path,
    entry: &ContainerEntry,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "Merge output aliases source"
    );
    let mut source = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&source)?;
    ensure!(
        entry
            .offset
            .checked_add(entry.size)
            .is_some_and(|end| end <= stamp.length),
        "Merge source region outside package"
    );
    // A staging file may contain an encoded NCZ, not just a raw NCA.
    // Copy the exact region without transforming it.
    let parent = output.parent().context("Merge output directory missing")?;
    let stage = tempfile::Builder::new()
        .prefix("nsrp_merge_raw_")
        .suffix(".partial")
        .tempfile_in(parent)?;
    let mut out = BufWriter::with_capacity(
        entry.size.clamp(1, 2 * 1024 * 1024) as usize,
        stage.reopen()?,
    );
    let mut scratch =
        crate::memory_budget::try_zeroed::<u8>(entry.size.clamp(1, 2 * 1024 * 1024) as usize)?;
    crate::ops::compress::copy_plain_region(
        &mut source,
        entry.offset,
        entry.size,
        &mut out,
        &mut scratch,
        cancel,
    )?;
    out.flush()?;
    drop(out);
    ensure!(
        stage.as_file().metadata()?.len() == entry.size,
        "Merge staging size mismatch"
    );
    crate::atomic_file::check_stable_input(input, &source, &stamp)?;
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    // This is a private workspace intermediate; final output durability
    // remains enforced by the package publisher.
    stage.persist(output).map_err(|e| e.error)?;
    Ok(())
}

fn meta_order(value: ContentMetaType) -> u8 {
    match value {
        ContentMetaType::Base => 0,
        ContentMetaType::Update => 1,
        ContentMetaType::Dlc => 2,
        ContentMetaType::Other(_) => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::hfs0;
    use crate::formats::pfs0::{Pfs0Index, build_from_paths};
    use crate::ops::cnmt::CnmtContent;
    use crate::ops::cnmt::compressed_tests::fixture as encrypted_cnmt_fixture;
    use std::collections::HashMap;
    use std::io::SeekFrom;

    #[test]
    fn stage7500_merge_raw_staging_is_exact_and_preserves_previous_on_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("encoded.nsz");
        let data: Vec<u8> = (0..131072).map(|i| (i % 251) as u8).collect();
        fs::write(&source, &data)?;
        let output = temp.path().join("content.ncz");
        let cancel = AtomicBool::new(false);
        let mut entry = ContainerEntry {
            name: "content.ncz".into(),
            offset: 8192,
            size: 32768,
        };
        materialize_raw(&source, &entry, &output, &cancel)?;
        assert_eq!(fs::read(&output)?, data[8192..40960]);
        let previous = fs::read(&output)?;
        entry.size = u64::MAX;
        assert!(materialize_raw(&source, &entry, &output, &cancel).is_err());
        assert_eq!(fs::read(&output)?, previous);
        entry.size = 32768;
        cancel.store(true, Ordering::Relaxed);
        assert!(materialize_raw(&source, &entry, &output, &cancel).is_err());
        assert_eq!(fs::read(&output)?, previous);
        cancel.store(false, Ordering::Relaxed);
        assert!(materialize_raw(&source, &entry, &source, &cancel).is_err());
        assert_eq!(fs::read(&source)?, data);
        assert_eq!(fs::read_dir(temp.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn stage72_output_format_and_compression_extension_matrix() {
        assert_eq!(MergeFormat::Nsp.output_extension(false), "nsp");
        assert_eq!(MergeFormat::Nsp.output_extension(true), "nsz");
        assert_eq!(MergeFormat::Xci.output_extension(false), "xci");
        assert_eq!(MergeFormat::Xci.output_extension(true), "xcz");
    }

    #[test]
    fn stage78_missing_delta_is_optional_but_missing_program_is_not() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source_path = temp.path().join("source.nsp");
        fs::write(&source_path, vec![0u8; 0x2000])?;
        let content = |id: &str, content_type: u8| CnmtContent {
            hash: [0xAB; 32],
            nca_id: id.to_owned(),
            size: 0x400,
            content_type,
        };
        let delta = content("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 6);
        let program = content("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 1);
        let meta_name = "cccccccccccccccccccccccccccccccc.cnmt.nca";
        let source = SourceInfo {
            original: source_path.clone(),
            path: source_path,
            entries: vec![ContainerEntry {
                name: meta_name.to_owned(),
                offset: 0,
                size: 0x400,
            }],
            cnmts: Vec::new(),
        };
        let mut sources = vec![source];
        let mut candidate = Candidate {
            source: 0,
            cnmt: CnmtInfo {
                cnmt_nca_name: meta_name.to_owned(),
                title_id: "0100000000000800".to_owned(),
                version: 1,
                meta_type: ContentMetaType::Update,
                required_system_version: 0,
                contents: vec![delta.clone()],
                raw: vec![],
            },
        };
        let preset = include_bytes!("../../bin/game_info_preset.ini");
        let cancel = AtomicBool::new(false);
        assert!(!include_merge_content(&candidate, &delta, &sources));
        assert!(include_merge_content(&candidate, &program, &sources));
        assert!(plan_direct_xci_members(&[candidate.clone()], &sources, preset, &cancel).is_ok());

        // Both the indexed direct planner and the legacy selection must
        // reject missing fragments outside the narrow ticketless update case.
        let assert_required = |candidate: &Candidate, sources: &[SourceInfo]| {
            assert!(include_merge_content(
                candidate,
                &candidate.cnmt.contents[0],
                sources
            ));
            assert!(
                plan_direct_merge_members(std::slice::from_ref(candidate), sources, &cancel)
                    .is_err()
            );
            assert!(
                plan_direct_xci_members(std::slice::from_ref(candidate), sources, preset, &cancel)
                    .is_err()
            );
        };
        for meta_type in [
            ContentMetaType::Base,
            ContentMetaType::Dlc,
            ContentMetaType::Other(0),
        ] {
            let mut invalid = candidate.clone();
            invalid.cnmt.meta_type = meta_type;
            assert_required(&invalid, &sources);
        }
        for invalid in [
            CnmtContent {
                hash: [0; 32],
                ..delta.clone()
            },
            CnmtContent {
                size: 0,
                ..delta.clone()
            },
            program,
        ] {
            let mut required = candidate.clone();
            required.cnmt.contents = vec![invalid];
            assert_required(&required, &sources);
        }
        sources[0].entries.push(ContainerEntry {
            name: "01000000000008000000000000000001.TIK".into(),
            offset: 0x800,
            size: 0x190,
        });
        assert_required(&candidate, &sources);
        sources[0].entries.pop();

        sources[0].entries.push(ContainerEntry {
            name: format!("{}.nca", delta.nca_id),
            offset: 0x400,
            size: delta.size,
        });
        assert!(include_merge_content(&candidate, &delta, &sources));
        assert!(
            plan_direct_merge_members(std::slice::from_ref(&candidate), &sources, &cancel).is_ok()
        );
        candidate.cnmt.contents[0].size += 1;
        assert_required(&candidate, &sources);
        Ok(())
    }

    /// Opt-in regression for a locally supplied ticketless NSZ split. It
    /// reproduces the real base+update failure and the complete four-package
    /// merge without embedding private files or credentials in the source.
    #[test]
    #[ignore = "Requires existing local split NSP files and an empty QA output directory"]
    fn stage71_real_ticketless_split_roundtrip_merge() -> Result<()> {
        let split_dir = PathBuf::from(
            std::env::var_os("NSRP_MERGE_QA_SPLIT_DIR").context("Missing split QA fixture")?,
        );
        let output_root = PathBuf::from(
            std::env::var_os("NSRP_MERGE_QA_OUTPUT").context("Missing QA output root")?,
        );
        let resource_dir = PathBuf::from(
            std::env::var_os("NSRP_MERGE_QA_RESOURCES").context("Missing resource root")?,
        );
        let prod_keys =
            PathBuf::from(std::env::var_os("NSRP_MERGE_QA_KEYS").context("Missing QA keys path")?);
        let hactool = resource_dir.join("bin").join("native-only");
        let mode = std::env::var("NSRP_MERGE_QA_MODE").context("Missing QA mode")?;
        ensure!(
            matches!(mode.as_str(), "xci" | "xcz2" | "xcz" | "nsz" | "nsp"),
            "Invalid QA mode"
        );
        ensure!(
            !output_root.exists(),
            "Refusing to overwrite an existing QA result"
        );
        let files = fs::read_dir(&split_dir)?
            .map(|e| e.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        let choose = |tag: &str| -> Result<PathBuf> {
            files
                .iter()
                .find(|p| {
                    p.is_file()
                        && p.file_name()
                            .is_some_and(|s| s.to_string_lossy().contains(tag))
                        && p.extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("nsp"))
                })
                .cloned()
                .with_context(|| format!("Missing split {tag} fixture"))
        };
        let mut inputs = vec![choose("[Base]")?, choose("[Update]")?];
        if matches!(mode.as_str(), "xcz" | "nsz" | "nsp") {
            let mut dlcs = files
                .iter()
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .is_some_and(|s| s.to_string_lossy().contains("[DLC]"))
                        && p.extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("nsp"))
                })
                .cloned()
                .collect::<Vec<_>>();
            dlcs.sort();
            ensure!(dlcs.len() == 2, "Expected two DLC packages");
            inputs.extend(dlcs);
        }
        let snapshots = inputs
            .iter()
            .map(|p| Ok((p.clone(), fs::metadata(p)?.len())))
            .collect::<Result<Vec<_>>>()?;
        let mut keys = KeySet::load_with_local_title_keys(&prod_keys)?;
        let cancel = AtomicBool::new(false);
        let opts = MergeOptions {
            output_format: if matches!(mode.as_str(), "nsz" | "nsp") {
                MergeFormat::Nsp
            } else {
                MergeFormat::Xci
            },
            compress_after: !matches!(mode.as_str(), "xci" | "nsp"),
            use_game_title: true,
            decompression_threads: 4,
            compression: CompressOptions {
                level: 3,
                threads: 4,
                block_mode: true,
                long_mode: false,
            },
        };
        let outputs = merge_packages(
            &inputs,
            &output_root,
            true,
            &resource_dir,
            &hactool,
            &prod_keys,
            &mut keys,
            &opts,
            &cancel,
            &mut |_| {},
            &mut |line| println!("{line}"),
        )?;
        ensure!(outputs.len() == 1, "Expected one merged output");
        let output = &outputs[0];
        ensure!(output.is_file() && fs::metadata(output)?.len() > 100_000);
        let entries = container::list_entries(output, true)?;
        let expected_cnmts = if matches!(mode.as_str(), "xci" | "xcz2") {
            2
        } else {
            4
        };
        ensure!(
            entries
                .iter()
                .filter(|entry| cnmt::is_cnmt_container_entry(&entry.name))
                .count()
                == expected_cnmts,
            "Merged output must preserve every selected CNMT"
        );
        for (file, old_len) in snapshots {
            ensure!(
                fs::metadata(file)?.len() == old_len,
                "Original fixture length changed"
            );
        }
        println!(
            "STAGE71_MERGE_PASS mode={mode} size={} cnmts={expected_cnmts} output={}",
            fs::metadata(output)?.len(),
            output.display()
        );
        Ok(())
    }

    #[test]
    fn stage38_compressed_cnmt_direct_xci_merge_and_atomic_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let preset = include_bytes!("../../bin/game_info_preset.ini");
        for block in [false, true] {
            let f = encrypted_cnmt_fixture(temp.path(), block)?;
            assert!(native_compressed_cnmts_readable(&f.nsz, &f.keys, &cancel));
            assert!(native_compressed_cnmts_readable(&f.xcz, &f.keys, &cancel));
            let original_sha = Sha256::digest(fs::read(&f.nsz)?);
            let work = temp.path().join(format!("prepared_work_{block}"));
            fs::create_dir_all(&work)?;
            let prepared = prepare_merge_inputs(
                std::slice::from_ref(&f.nsz),
                &work,
                2,
                Some(&f.keys),
                None,
                &cancel,
                &mut |_| {},
            )?;
            assert_eq!(prepared[0], (f.nsz.clone(), f.nsz.clone()));
            assert!(!work.join("prepared_0.nsp").exists());

            let entries = container::list_entries(&f.nsz, true)?;
            let meta_entry = entries
                .iter()
                .find(|entry| entry.name == "base.cnmt.ncz")
                .context("Compressed metadata missing")?;
            let info = cnmt::read_cnmt_from_container_entry(&f.nsz, meta_entry, &f.keys, &cancel)?;
            let candidate = Candidate {
                source: 0,
                cnmt: info.clone(),
            };
            let source = SourceInfo {
                original: f.nsz.clone(),
                path: f.nsz.clone(),
                entries: entries.clone(),
                cnmts: vec![info],
            };
            let members = plan_direct_xci_members(
                std::slice::from_ref(&candidate),
                std::slice::from_ref(&source),
                preset,
                &cancel,
            )?
            .context("Supported Stage38 compressed CNMT was rejected")?;
            assert_eq!(members.len(), 4);
            assert!(members.iter().any(|m| m.name == f.meta_name && m.ncz));
            assert!(members.iter().all(|m| m.path == f.nsz));

            let merged_nsp = temp.path().join(format!("stage38_{block}.nsp"));
            write_direct_merged_nsp(&merged_nsp, &members, &f.keys, &cancel, &mut |_| {})?;
            let nsp_index = Pfs0Index::parse(&merged_nsp)?;
            assert_eq!(nsp_index.entries.len(), 4);
            for entry in &nsp_index.entries {
                let actual = nsp_index.read_entry(&merged_nsp, entry)?;
                if entry.name == f.meta_name {
                    assert_eq!(actual, f.nca);
                } else {
                    let (_, path) = f
                        .content_paths
                        .iter()
                        .find(|(name, _)| name == &entry.name)
                        .context("Missing reference NSP member")?;
                    assert_eq!(actual, fs::read(path)?);
                }
            }

            let merged = temp.path().join(format!("stage38_{block}.xci"));
            write_direct_merged_xci(&merged, &members, preset, &f.keys, &cancel, &mut |_| {})?;
            let leaf = hfs0::collect_leaf_entries(&merged, true)?;
            assert_eq!(leaf.len(), 4);
            for (name, offset, size) in &leaf {
                let mut file = File::open(&merged)?;
                file.seek(SeekFrom::Start(*offset))?;
                let mut bytes = vec![0u8; *size as usize];
                file.read_exact(&mut bytes)?;
                if name == &f.meta_name {
                    assert_eq!(bytes, f.nca);
                } else {
                    let source_path = f
                        .content_paths
                        .iter()
                        .find(|(n, _)| n == name)
                        .context("Unknown merged content")?;
                    assert_eq!(bytes, fs::read(&source_path.1)?);
                }
            }
            assert_eq!(Sha256::digest(fs::read(&f.nsz)?), original_sha);

            let protected = temp.path().join(format!("prior_{block}.xci"));
            fs::write(&protected, b"prior verified XCI must remain")?;
            let aborted = AtomicBool::new(true);
            assert!(
                write_direct_merged_xci(
                    &protected,
                    &members,
                    preset,
                    &f.keys,
                    &aborted,
                    &mut |_| {}
                )
                .is_err()
            );
            assert_eq!(fs::read(&protected)?, b"prior verified XCI must remain");

            // Corrupt the embedded content in a disposable copy, never the source.
            let damaged = temp.path().join(format!("damaged_{block}.nsz"));
            fs::copy(&f.nsz, &damaged)?;
            let corrupt_entry = entries
                .iter()
                .find(|e| e.name == f.content_paths[0].0)
                .context("Missing SHA-authenticated NCA")?;
            let mut edit = fs::OpenOptions::new().write(true).open(&damaged)?;
            edit.seek(SeekFrom::Start(corrupt_entry.offset + 0x200))?;
            edit.write_all(b"tamper")?;
            edit.flush()?;
            drop(edit);
            let mut damaged_source = source;
            damaged_source.path = damaged.clone();
            damaged_source.original = damaged;
            let damaged_members =
                plan_direct_xci_members(&[candidate], &[damaged_source], preset, &cancel)?
                    .context("Corrupted input should reach SHA verification")?;
            assert!(
                write_direct_merged_xci(
                    &protected,
                    &damaged_members,
                    preset,
                    &f.keys,
                    &cancel,
                    &mut |_| {}
                )
                .is_err()
            );
            let protected_nsp = temp.path().join(format!("prior_{block}.nsp"));
            fs::write(&protected_nsp, b"prior verified NSP must remain")?;
            assert!(
                write_direct_merged_nsp(
                    &protected_nsp,
                    &damaged_members,
                    &f.keys,
                    &cancel,
                    &mut |_| {}
                )
                .is_err()
            );
            assert_eq!(fs::read(&protected_nsp)?, b"prior verified NSP must remain");
            assert!(
                write_direct_merged_nsp(&protected_nsp, &members, &f.keys, &aborted, &mut |_| {})
                    .is_err()
            );
            assert_eq!(fs::read(&protected_nsp)?, b"prior verified NSP must remain");
            assert_eq!(fs::read(protected)?, b"prior verified XCI must remain");
        }
        Ok(())
    }

    #[test]
    fn stage38_duplicate_plain_and_compressed_cnmt_disables_native_path() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let f = encrypted_cnmt_fixture(temp.path(), false)?;
        let duplicate = temp.path().join("duplicate.nsz");
        build_from_paths(
            &[
                (f.meta_name, f.nca_path),
                ("base.cnmt.ncz".to_owned(), f.ncz_path),
            ],
            &duplicate,
        )?;
        assert!(!native_compressed_cnmts_readable(
            &duplicate,
            &f.keys,
            &AtomicBool::new(false)
        ));
        Ok(())
    }

    /// Exercise the same selected-CNMT precedence as a real multi-source
    /// game. The reference builder first copies four NCA payloads, while the
    /// Stage36 writer reads their original NSP container ranges directly.
    #[test]
    fn stage36_multi_package_direct_xci_matches_reference_with_zero_nca_staging() -> Result<()> {
        let work = tempfile::tempdir()?;
        let mut sources = Vec::<SourceInfo>::new();
        let mut candidates = Vec::<Candidate>::new();
        let mut reference = Vec::<(String, PathBuf)>::new();
        for i in 0..2u8 {
            let title_id = if i == 0 {
                "0100123456780000"
            } else {
                "0100123456780800"
            };
            let name = format!("{title_id}.cnmt.nca");
            let meta = work.path().join(format!("meta_{i}"));
            fs::write(&meta, vec![0x40 + i; 64 * 1024])?;
            reference.push((name.clone(), meta.clone()));
            let nca_id = format!("{:032x}", 0xdead_u32 + i as u32);
            let content_name = format!("{nca_id}.nca");
            let content_path = work.path().join(format!("content_{i}"));
            let bytes = vec![0x90 + i; 640 * 1024];
            let hash: [u8; 32] = Sha256::digest(&bytes).into();
            fs::write(&content_path, &bytes)?;
            reference.push((content_name.clone(), content_path.clone()));
            let nsp = work.path().join(format!("source_{i}.nsp"));
            build_from_paths(&[(name.clone(), meta), (content_name, content_path)], &nsp)?;
            let mut candidate = candidate(
                i as usize,
                title_id,
                if i == 0 {
                    ContentMetaType::Base
                } else {
                    ContentMetaType::Update
                },
            );
            candidate.cnmt.contents.push(CnmtContent {
                hash,
                nca_id,
                size: bytes.len() as u64,
                content_type: 1,
            });
            sources.push(SourceInfo {
                original: nsp.clone(),
                path: nsp.clone(),
                entries: container::list_entries(&nsp, true)?,
                cnmts: vec![candidate.cnmt.clone()],
            });
            candidates.push(candidate);
        }
        let preset = include_bytes!("../../bin/game_info_preset.ini");
        let cancel = AtomicBool::new(false);
        let planned = plan_direct_xci_members(&candidates, &sources, preset, &cancel)?
            .context("Stage36 synthetic default card unexpectedly unsupported")?;
        assert_eq!(planned.len(), 4);
        assert!(planned.iter().all(|member| !member.ncz));
        assert!(
            planned
                .iter()
                .all(|member| !member.path.starts_with(work.path().join("group")))
        );

        let keys = KeySet {
            prod: HashMap::new(),
            title: HashMap::new(),
        };
        let direct = work.path().join("native_direct.xci");
        let mut xci_progress = Vec::new();
        write_direct_merged_xci(&direct, &planned, preset, &keys, &cancel, &mut |fraction| {
            if fraction == 1.0 {
                assert!(
                    direct.is_file(),
                    "completion reported before XCI publication"
                );
            }
            xci_progress.push(fraction);
        })?;
        assert_eq!(xci_progress.last().copied(), Some(1.0));
        assert!(xci_progress.len() > 2);
        assert!(xci_progress.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(
            xci_progress[..xci_progress.len() - 1]
                .iter()
                .all(|&p| p < 1.0)
        );
        let previous_xci = fs::read(&direct)?;
        let stop_xci = AtomicBool::new(false);
        let before_xci_count = fs::read_dir(work.path())?.count();
        assert!(
            write_direct_merged_xci(
                &direct,
                &planned,
                preset,
                &keys,
                &stop_xci,
                &mut |fraction| {
                    if fraction > 0.0 {
                        stop_xci.store(true, Ordering::Relaxed);
                    }
                }
            )
            .is_err()
        );
        assert_eq!(fs::read(&direct)?, previous_xci);
        assert_eq!(fs::read_dir(work.path())?.count(), before_xci_count);
        let xci_alias = work.path().join("source_alias.xci");
        fs::hard_link(&sources[0].path, &xci_alias)?;
        let xci_alias_hash = Sha256::digest(fs::read(&xci_alias)?);
        assert!(
            write_direct_merged_xci(&xci_alias, &planned, preset, &keys, &cancel, &mut |_| {})
                .is_err()
        );
        assert_eq!(Sha256::digest(fs::read(&xci_alias)?), xci_alias_hash);
        assert_eq!(Sha256::digest(fs::read(&sources[0].path)?), xci_alias_hash);
        let direct_nsp = work.path().join("native_direct.nsp");
        let mut progress = Vec::new();
        write_direct_merged_nsp(&direct_nsp, &planned, &keys, &cancel, &mut |fraction| {
            if fraction == 1.0 {
                assert!(
                    direct_nsp.is_file(),
                    "completion reported before publication"
                );
            }
            progress.push(fraction);
        })?;
        assert_eq!(progress.last().copied(), Some(1.0));
        assert!(progress.len() > 2);
        assert!(progress.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(progress[..progress.len() - 1].iter().all(|&p| p < 1.0));
        let stopped = AtomicBool::new(false);
        let previous = fs::read(&direct_nsp)?;
        let before_count = fs::read_dir(work.path())?.count();
        assert!(
            write_direct_merged_nsp(&direct_nsp, &planned, &keys, &stopped, &mut |fraction| {
                if fraction > 0.0 {
                    stopped.store(true, Ordering::Relaxed);
                }
            })
            .is_err()
        );
        assert_eq!(fs::read(&direct_nsp)?, previous);
        assert_eq!(fs::read_dir(work.path())?.count(), before_count);
        let baseline_nsp = work.path().join("native_reference.nsp");
        reference.sort_by(|a, b| a.0.cmp(&b.0));
        build_from_paths(&reference, &baseline_nsp)?;
        assert_eq!(fs::read(&direct_nsp)?, fs::read(&baseline_nsp)?);
        let source_hash = Sha256::digest(fs::read(&sources[0].path)?);
        let alias = work.path().join("source_alias.nsp");
        fs::hard_link(&sources[0].path, &alias)?;
        assert!(write_direct_merged_nsp(&alias, &planned, &keys, &cancel, &mut |_| {}).is_err());
        assert_eq!(Sha256::digest(fs::read(&sources[0].path)?), source_hash);
        assert_eq!(Sha256::digest(fs::read(&alias)?), source_hash);
        let staged = work.path().join("reference_work");
        for partition in ["secure", "normal", "update"] {
            fs::create_dir_all(staged.join(partition))?;
        }
        for (name, path) in reference {
            fs::copy(&path, staged.join("secure").join(name))?;
        }
        let baseline = work.path().join("native_staged.xci");
        native_xci::build_default_xci(&baseline, &staged, &cancel)?;
        let a = fs::read(&direct)?;
        let b = fs::read(&baseline)?;
        assert_eq!(a.len(), b.len());
        assert_eq!(&a[0x100..], &b[0x100..]);
        assert_eq!(hfs0::collect_leaf_entries(&direct, false)?.len(), 4);

        // Source tampering is a fatal CNMT SHA failure, NOT a silent
        // fallback or a truncation of the user's previous output.
        let protected = work.path().join("user_previous.xci");
        fs::write(&protected, b"keep the old verified output")?;
        // Mutate the *embedded* NSP region, not the loose source file that
        // was copied into the NSP earlier by the synthetic test fixture.
        let name = format!("{}.nca", candidates[1].cnmt.contents[0].nca_id);
        let entry = sources[1]
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .context("Missing synthetic content NCA")?;
        let mut corrupted = fs::OpenOptions::new().write(true).open(&sources[1].path)?;
        corrupted.seek(SeekFrom::Start(entry.offset + 0x100))?;
        corrupted.write_all(&[0xfe])?;
        corrupted.flush()?;
        drop(corrupted);
        assert!(
            write_direct_merged_xci(&protected, &planned, preset, &keys, &cancel, &mut |_| {})
                .is_err()
        );
        assert_eq!(fs::read(&protected)?, b"keep the old verified output");
        let aborted = AtomicBool::new(true);
        assert!(
            write_direct_merged_xci(&protected, &planned, preset, &keys, &aborted, &mut |_| {})
                .is_err()
        );
        assert_eq!(fs::read(&protected)?, b"keep the old verified output");
        Ok(())
    }

    fn candidate(source: usize, title_id: &str, meta_type: ContentMetaType) -> Candidate {
        Candidate {
            source,
            cnmt: CnmtInfo {
                cnmt_nca_name: format!("{title_id}.cnmt.nca"),
                title_id: title_id.to_owned(),
                version: 1,
                meta_type,
                required_system_version: 0,
                contents: Vec::new(),
                raw: Vec::new(),
            },
        }
    }

    #[test]
    fn xci_game_content_stays_in_secure_partition() {
        assert_eq!(partition_for_meta(ContentMetaType::Base), "secure");
        assert_eq!(partition_for_meta(ContentMetaType::Update), "secure");
        assert_eq!(partition_for_meta(ContentMetaType::Dlc), "secure");
        assert_eq!(partition_for_meta(ContentMetaType::Other(0x90)), "secure");
    }

    #[test]
    fn merge_rejects_original_and_cross_input_output_aliases() -> Result<()> {
        use crate::crypto::nca_ctr_xcrypt_range;
        use crate::formats::{ncz::NCZ_HEADER_SIZE, pfs0::Pfs0Index};
        use std::io::Cursor;

        let temp = tempfile::tempdir()?;
        let fixture = encrypted_cnmt_fixture(temp.path(), false)?;
        let base = temp.path().join("[Merged] Game [B+U131072].nsp");
        fs::copy(&fixture.nsp, &base)?;

        // Derive a valid synthetic update CNMT from the encrypted base
        // fixture so the real multi-source merge reaches destination planning.
        let mut update_meta = fixture.nca.clone();
        let mut counter = [0u8; 16];
        counter[..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        let section = &mut update_meta[NCZ_HEADER_SIZE..];
        nca_ctr_xcrypt_range(section, &[0x42; 16], &counter, NCZ_HEADER_SIZE as u64)?;
        let index = Pfs0Index::parse_reader(&mut Cursor::new(&*section), 0, section.len() as u64)?;
        let cnmt = index
            .entry("metadata.cnmt")
            .context("Missing synthetic CNMT")?;
        let at = (index.data_start + cnmt.offset) as usize;
        section[at..at + 8].copy_from_slice(&0x0100_1234_5678_0800u64.to_le_bytes());
        section[at + 8..at + 12].copy_from_slice(&131_072u32.to_le_bytes());
        section[at + 0x0c] = 0x81;
        nca_ctr_xcrypt_range(section, &[0x42; 16], &counter, NCZ_HEADER_SIZE as u64)?;
        let meta_path = temp.path().join("update.cnmt.nca");
        fs::write(&meta_path, update_meta)?;
        let update = temp.path().join("update.nsp");
        let members = std::iter::once(("update.cnmt.nca".to_owned(), meta_path))
            .chain(fixture.content_paths.iter().cloned())
            .collect::<Vec<_>>();
        build_from_paths(&members, &update)?;
        let prod_keys = temp.path().join("synthetic.keys");
        fs::write(
            &prod_keys,
            fixture
                .keys
                .prod
                .iter()
                .map(|(name, bytes)| format!("{name} = {}", hex::encode(bytes)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let original_base = fs::read(&base)?;
        let original_update = fs::read(&update)?;
        let inputs = [base.clone(), update.clone()];
        let mut keys = fixture.keys.clone();
        for (output_format, compress_after) in [
            (MergeFormat::Nsp, false),
            (MergeFormat::Nsp, true),
            (MergeFormat::Xci, false),
            (MergeFormat::Xci, true),
        ] {
            let destination = temp.path().join(format!(
                "[Merged] Game [B+U131072].{}",
                output_format.output_extension(compress_after)
            ));
            if destination != base {
                fs::hard_link(&update, &destination)?;
            }
            let error = merge_packages(
                &inputs,
                temp.path(),
                true,
                temp.path(),
                &temp.path().join("no-tools"),
                &prod_keys,
                &mut keys,
                &MergeOptions {
                    output_format,
                    compress_after,
                    use_game_title: false,
                    decompression_threads: 1,
                    compression: CompressOptions::default(),
                },
                &AtomicBool::new(false),
                &mut |_| {},
                &mut |_| {},
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("overwrite an input file"),
                "{error:#}"
            );
            assert_eq!(fs::read(&base)?, original_base);
            assert_eq!(fs::read(&update)?, original_update);
            if destination != base {
                assert_eq!(fs::read(destination)?, original_update);
            }
        }
        Ok(())
    }

    #[test]
    fn stage11056_same_title_merge_groups_preserve_prior_outputs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = temp.path();
        let base_name = "[Merged] Same Game [B+U131072]";
        let first = distinct_group_output(directory, base_name, "nsp", "0100123456780000", &[])?;
        fs::write(&first, b"first group")?;
        let second = distinct_group_output(
            directory,
            base_name,
            "nsp",
            "0100123456790000",
            std::slice::from_ref(&first),
        )?;
        assert_eq!(
            second,
            directory.join(format!("{base_name} [0100123456790000].nsp"))
        );
        fs::write(&second, b"second group")?;
        let third = distinct_group_output(
            directory,
            base_name,
            "nsp",
            "0100123456790000",
            &[first.clone(), second.clone()],
        )?;
        assert_eq!(
            third,
            directory.join(format!("{base_name} [0100123456790000-2].nsp"))
        );
        let alias = directory.join("alias.nsp");
        fs::hard_link(&first, &alias)?;
        let alias_result = distinct_group_output(
            directory,
            "alias",
            "nsp",
            "0100123456800000",
            std::slice::from_ref(&first),
        )?;
        assert_eq!(alias_result, directory.join("alias [0100123456800000].nsp"));
        assert!(ensure_distinct_output([first.as_path(), second.as_path()], &alias).is_err());
        assert_eq!(fs::read(&first)?, b"first group");
        assert_eq!(fs::read(&second)?, b"second group");
        assert_eq!(fs::read(&alias)?, b"first group");
        Ok(())
    }

    #[test]
    fn already_integrated_single_source_is_not_a_merge_group() {
        let same_source = vec![
            candidate(0, "0100123456780000", ContentMetaType::Base),
            candidate(0, "0100123456780800", ContentMetaType::Update),
        ];
        assert!(!has_multiple_sources(&same_source));

        let separate_sources = vec![
            candidate(0, "0100123456780000", ContentMetaType::Base),
            candidate(1, "0100123456780800", ContentMetaType::Update),
        ];
        let multiple_sources = has_multiple_sources(&separate_sources);
        assert!(multiple_sources);

        assert_eq!(
            strip_bracket_tags("[0100123456780000] Example Game [v65536]"),
            "Example Game"
        );
        let mut update = candidate(1, "0100123456780800", ContentMetaType::Update);
        update.cnmt.version = 65536;
        let tagged = vec![
            candidate(0, "0100123456780000", ContentMetaType::Base),
            update,
            candidate(2, "0100123456781001", ContentMetaType::Dlc),
        ];
        assert_eq!(
            merge_content_tag(&tagged).as_deref(),
            Some("[B+U65536+1DLC]")
        );
    }

    #[test]
    fn stage11013_raw_only_nsz_keeps_complete_preflight() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let f = encrypted_cnmt_fixture(temp.path(), false)?;
        let prod = temp.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, value)| format!("{name} = {}", hex::encode(value)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let helper = temp.path().join("missing-helper.exe");
        let raw = temp.path().join("raw.nsz");
        fs::copy(&f.nsp, &raw)?;
        let original = fs::read(&raw)?;
        let cancel = AtomicBool::new(false);
        let work = temp.path().join("work");
        fs::create_dir(&work)?;
        let mut logs = Vec::new();
        let prepared = prepare_merge_inputs(
            std::slice::from_ref(&raw),
            &work,
            8,
            None,
            Some((&helper, &prod)),
            &cancel,
            &mut |line| logs.push(line),
        )?;
        assert_eq!(prepared, [(raw.clone(), raw.clone())]);
        assert_eq!(fs::read_dir(&work)?.count(), 0);
        assert!(logs.iter().any(|line| line.contains("Verified NSZ")));
        let baseline = temp.path().join("baseline.nsp");
        decompress_nsz_repaired(
            &raw,
            &baseline,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(fs::read(&baseline)?, original);
        assert_eq!(fs::read(&raw)?, original);

        // A damaged member that would not be chosen by a later group must
        // still fail the whole preparation, before publishing any output.
        let damaged = temp.path().join("damaged.nsz");
        fs::copy(&raw, &damaged)?;
        let index = Pfs0Index::parse(&damaged)?;
        let last = index
            .entry(&f.content_paths.last().unwrap().0)
            .context("Missing content")?;
        {
            let mut file = fs::OpenOptions::new().write(true).open(&damaged)?;
            file.seek(SeekFrom::Start(
                index.data_start + last.offset + last.size - 1,
            ))?;
            file.write_all(&[0xff])?;
        }
        let err = prepare_merge_inputs(
            &[damaged],
            &work,
            8,
            None,
            Some((&helper, &prod)),
            &cancel,
            &mut |_| {},
        )
        .expect_err("Corrupt unselected member must fail preflight");
        assert!(crate::integrity::is_mismatch(&err), "{err:#}");
        assert_eq!(fs::read_dir(&work)?.count(), 0);
        assert!(
            verify_direct_ticketless_nsz(&raw, &helper, &prod, &AtomicBool::new(true)).is_err()
        );
        assert!(verify_direct_ticketless_nsz(
            &f.nsz, &helper, &prod, &cancel
        )?);

        let ticket = temp.path().join("ticket.bin");
        fs::write(&ticket, vec![0x44; 0x190])?;
        let ticketed = temp.path().join("ticketed.nsz");
        let mut files = vec![(f.meta_name.clone(), f.nca_path.clone())];
        files.extend(f.content_paths.iter().cloned());
        files.push(("01001234567800000000000000000001.tik".into(), ticket));
        build_from_paths(&files, &ticketed)?;
        assert!(!verify_direct_ticketless_nsz(
            &ticketed, &helper, &prod, &cancel
        )?);
        assert_eq!(fs::read(&raw)?, original);
        Ok(())
    }

    #[test]
    fn stage11016_mixed_nsz_preflight_preserves_full_verification() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        let temp = tempfile::tempdir()?;
        let f = encrypted_cnmt_fixture(temp.path(), false)?;
        let prod = temp.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, value)| format!("{name} = {}", hex::encode(value)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let helper = temp.path().join("missing-helper.exe");
        let work = temp.path().join("work");
        fs::create_dir(&work)?;
        let cancel = AtomicBool::new(false);
        let raw = fs::read(&f.content_paths[0].1)?;
        let encode = |bytes: &[u8]| -> Result<Vec<u8>> {
            build_streaming(
                &bytes[..NCZ_HEADER_SIZE],
                &bytes[NCZ_HEADER_SIZE..],
                &[NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: (bytes.len() - NCZ_HEADER_SIZE) as u64,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                3,
            )
        };
        let packed = temp.path().join("known.ncz");
        fs::write(&packed, encode(&raw)?)?;
        let packed_name = format!("{}.ncz", f.content_paths[0].0.trim_end_matches(".nca"));
        let padding = temp.path().join("auxiliary.bin");
        fs::write(&padding, vec![0xa5; 4 * 1024 * 1024])?;
        let mut files = vec![
            ("base.cnmt.ncz".to_owned(), f.ncz_path.clone()),
            (packed_name.clone(), packed),
        ];
        files.extend(f.content_paths.iter().skip(1).cloned());
        let heavy = temp.path().join("heavy.nsz");
        build_from_paths(&files, &heavy)?;
        assert!(!verify_direct_ticketless_nsz(
            &heavy, &helper, &prod, &cancel
        )?);
        assert!(verify_direct_nsz_with_space(
            &heavy,
            &helper,
            &prod,
            &cancel,
            Some(0),
            false
        )?);
        assert!(!verify_direct_nsz_with_space(
            &heavy,
            &helper,
            &prod,
            &cancel,
            Some(u64::MAX),
            false
        )?);
        files.push(("auxiliary.bin".into(), padding));
        let mixed = temp.path().join("mixed.nsz");
        build_from_paths(&files, &mixed)?;
        let original = fs::read(&mixed)?;
        assert_eq!(
            prepare_merge_inputs(
                std::slice::from_ref(&mixed),
                &work,
                1,
                None,
                Some((&helper, &prod)),
                &cancel,
                &mut |_| {}
            )?,
            [(mixed.clone(), mixed.clone())]
        );
        assert_eq!(fs::read_dir(&work)?.count(), 0);
        let baseline = temp.path().join("baseline.nsp");
        decompress_nsz_repaired(
            &mixed,
            &baseline,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        for (label, path) in [("direct", &mixed), ("staged", &baseline)] {
            let (entries, cnmts, _) = discover_game_metadata(
                path,
                &temp.path().join(format!("metadata_{label}")),
                &helper,
                &prod,
                &cancel,
            )?;
            let candidates = cnmts
                .iter()
                .cloned()
                .map(|cnmt| Candidate { source: 0, cnmt })
                .collect::<Vec<_>>();
            let source = SourceInfo {
                original: mixed.clone(),
                path: path.clone(),
                entries,
                cnmts,
            };
            let members = plan_direct_merge_members(&candidates, &[source], &cancel)?;
            assert_eq!(members.len(), 4);
            assert_eq!(
                members.iter().filter(|member| member.ncz).count(),
                if label == "direct" { 2 } else { 0 }
            );
            write_direct_merged_nsp(
                &temp.path().join(format!("{label}.nsp")),
                &members,
                &f.keys,
                &cancel,
                &mut |_| {},
            )?;
        }
        assert_eq!(
            fs::read(temp.path().join("direct.nsp"))?,
            fs::read(temp.path().join("staged.nsp"))?
        );
        let damaged = temp.path().join("damaged.ncz");
        let mut changed = raw;
        *changed.last_mut().unwrap() ^= 0x80;
        fs::write(&damaged, encode(&changed)?)?;
        files[1].1 = damaged;
        let bad = temp.path().join("bad.nsz");
        build_from_paths(&files, &bad)?;
        assert!(!verify_direct_ticketless_nsz(
            &bad, &helper, &prod, &cancel
        )?);
        assert!(!verify_direct_nsz_with_space(
            &bad,
            &helper,
            &prod,
            &cancel,
            Some(0),
            false
        )?);
        let err = prepare_merge_inputs(
            &[bad],
            &work,
            1,
            None,
            Some((&helper, &prod)),
            &cancel,
            &mut |_| {},
        )
        .expect_err("Failed NCZ qualification must fall back and reject corruption");
        assert!(crate::integrity::is_mismatch(&err), "{err:#}");
        assert_eq!(fs::read_dir(&work)?.count(), 0);
        files.push(f.content_paths[0].clone());
        let duplicate = temp.path().join("duplicate_restored.nsz");
        build_from_paths(&files, &duplicate)?;
        let err = verify_direct_ticketless_nsz(&duplicate, &helper, &prod, &cancel)
            .expect_err("NCZ/NCA output alias must fail");
        assert!(format!("{err:#}").contains("Duplicate restored NSP member"));
        assert_eq!(fs::read(&mixed)?, original);
        Ok(())
    }

    #[test]
    fn stage11020_repeated_ticketed_input_shares_verified_preparation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let f = encrypted_cnmt_fixture(temp.path(), false)?;
        let prod = temp.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, value)| format!("{name} = {}", hex::encode(value)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let helper = temp.path().join("missing-helper.exe");
        let ticket = temp.path().join("ticket.bin");
        // Force the ticket-bearing preparation path without a usable rights key:
        // this fixture has opaque dummy NCA headers, not retail NCA headers.
        fs::write(&ticket, vec![0; 0x190])?;
        let ticketed = temp.path().join("ticketed.nsz");
        let mut files = vec![("base.cnmt.ncz".into(), f.ncz_path.clone())];
        files.extend(f.content_paths.iter().cloned());
        files.push(("01001234567800000000000000000001.tik".into(), ticket));
        build_from_paths(&files, &ticketed)?;
        let original = fs::read(&ticketed)?;
        let work = temp.path().join("work");
        fs::create_dir(&work)?;
        let cancel = AtomicBool::new(false);
        let inputs = [ticketed.clone(), f.nsp.clone(), ticketed.clone()];
        let prepared = prepare_merge_inputs(
            &inputs,
            &work,
            8,
            None,
            Some((&helper, &prod)),
            &cancel,
            &mut |_| {},
        )?;
        let stage = work.join("prepared_0.nsp");
        assert_eq!(
            prepared,
            [
                (ticketed.clone(), stage.clone()),
                (f.nsp.clone(), f.nsp.clone()),
                (ticketed.clone(), stage.clone()),
            ]
        );
        assert_eq!(fs::read_dir(&work)?.count(), 1);
        let reference = temp.path().join("reference.nsp");
        decompress_nsz_repaired(
            &ticketed,
            &reference,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(fs::read(&stage)?, fs::read(&reference)?);
        assert_eq!(fs::read(&ticketed)?, original);
        assert!(
            prepare_merge_inputs(
                &inputs,
                &work,
                8,
                None,
                Some((&helper, &prod)),
                &AtomicBool::new(true),
                &mut |_| {},
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage11053_ticketed_direct_merge_requires_complete_exact_proof() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        use crate::ops::cnmt::compressed_tests::fixture_with_content_headers;
        let temp = tempfile::tempdir()?;
        let f = fixture_with_content_headers(temp.path(), false, true)?;
        let prod = temp.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, value)| format!("{name} = {}", hex::encode(value)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let helper = temp.path().join("missing-helper");
        let work = temp.path().join("work");
        fs::create_dir(&work)?;
        let cancel = AtomicBool::new(false);
        let ticket = temp.path().join("ticket.bin");
        let ticket_bytes = vec![0x44; 0x190];
        fs::write(&ticket, &ticket_bytes)?;
        let ticket_name = "01001234567800000000000000000001.TIK";
        let raw = fs::read(&f.content_paths[0].1)?;
        let encode = |bytes: &[u8]| -> Result<Vec<u8>> {
            build_streaming(
                &bytes[..NCZ_HEADER_SIZE],
                &bytes[NCZ_HEADER_SIZE..],
                &[NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: (bytes.len() - NCZ_HEADER_SIZE) as u64,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                3,
            )
        };
        let packed = temp.path().join("known.ncz");
        fs::write(&packed, encode(&raw)?)?;
        let packed_name = format!("{}.ncz", f.content_paths[0].0.trim_end_matches(".nca"));
        let padding = temp.path().join("padding.bin");
        fs::write(&padding, vec![0xa5; 4 * 1024 * 1024])?;
        let mut files = vec![
            ("base.cnmt.ncz".to_owned(), f.ncz_path.clone()),
            (packed_name, packed.clone()),
        ];
        files.extend(f.content_paths.iter().skip(1).cloned());
        files.push((ticket_name.into(), ticket));
        files.push(("auxiliary.bin".into(), padding));
        let input = temp.path().join("ticketed.nsz");
        build_from_paths(&files, &input)?;
        let original = fs::read(&input)?;
        assert!(!verify_direct_ticketless_nsz(
            &input, &helper, &prod, &cancel
        )?);
        assert!(verify_direct_nsz_with_space(
            &input,
            &helper,
            &prod,
            &cancel,
            Some(0),
            true
        )?);
        assert_eq!(
            prepare_merge_inputs(
                std::slice::from_ref(&input),
                &work,
                1,
                None,
                Some((&helper, &prod)),
                &cancel,
                &mut |_| {}
            )?,
            [(input.clone(), input.clone())]
        );
        assert_eq!(fs::read_dir(&work)?.count(), 0);
        let staged = temp.path().join("staged.nsp");
        decompress_nsz_repaired(
            &input,
            &staged,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        for (label, path) in [("direct", &input), ("staged", &staged)] {
            let (entries, cnmts, _) =
                discover_game_metadata(path, &work.join(label), &helper, &prod, &cancel)?;
            let candidates = cnmts
                .iter()
                .cloned()
                .map(|cnmt| Candidate { source: 0, cnmt })
                .collect::<Vec<_>>();
            let source = SourceInfo {
                original: input.clone(),
                path: path.clone(),
                entries,
                cnmts,
            };
            let members = plan_direct_merge_members(&candidates, &[source], &cancel)?;
            let output = temp.path().join(format!("{label}-merged.nsp"));
            write_direct_merged_nsp(&output, &members, &f.keys, &cancel, &mut |_| {})?;
            let index = Pfs0Index::parse(&output)?;
            assert_eq!(
                index.read_entry(&output, index.entry(ticket_name).context("Missing ticket")?)?,
                ticket_bytes
            );
        }
        assert_eq!(
            fs::read(temp.path().join("direct-merged.nsp"))?,
            fs::read(temp.path().join("staged-merged.nsp"))?
        );
        let declines = |name: &str, members: &[(String, PathBuf)]| -> Result<()> {
            let package = temp.path().join(name);
            build_from_paths(members, &package)?;
            assert!(!verify_direct_nsz_with_space(
                &package,
                &helper,
                &prod,
                &cancel,
                Some(0),
                true
            )?);
            Ok(())
        };
        let mut missing = files.clone();
        missing.remove(2);
        declines("missing.nsz", &missing)?;
        let mut unknown = files.clone();
        unknown.push(("unreferenced.nca".into(), f.content_paths[1].1.clone()));
        declines("unknown.nsz", &unknown)?;
        // An exact retail header may have a valid legacy counterpart, but
        // direct preparation must decline it so staged repair can preserve
        // the old behavior. This uses only the generated synthetic fixture.
        let mut historical = raw.clone();
        let mut header =
            crate::formats::nca::decrypt_header(&historical, &f.keys)?.decrypted_header;
        header[0x230..0x240].fill(0);
        crate::crypto::nca_xts_transform(
            &mut header,
            f.keys.prod_key("header_key").unwrap(),
            true,
        )?;
        historical[..header.len()].copy_from_slice(&header);
        fs::write(&packed, encode(&historical)?)?;
        declines("historical.nsz", &files)?;
        let repaired = temp.path().join("historical-repaired.nsp");
        decompress_nsz_repaired(
            &temp.path().join("historical.nsz"),
            &repaired,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(fs::read(&repaired)?, fs::read(&staged)?);
        // Distinct direct and historical inputs may coexist in the same
        // preparation pool. A repeated path must share its verified route,
        // while the raw NSP remains untouched and input order is preserved.
        let historical_input = temp.path().join("historical.nsz");
        let mixed_work = temp.path().join("mixed-work");
        fs::create_dir(&mixed_work)?;
        let mixed_inputs = [
            historical_input.clone(),
            input.clone(),
            staged.clone(),
            input.clone(),
            historical_input.clone(),
        ];
        let mixed_stage = mixed_work.join("prepared_0.nsp");
        assert_eq!(
            prepare_merge_inputs(
                &mixed_inputs,
                &mixed_work,
                4,
                None,
                Some((&helper, &prod)),
                &cancel,
                &mut |_| {}
            )?,
            [
                (historical_input.clone(), mixed_stage.clone()),
                (input.clone(), input.clone()),
                (staged.clone(), staged.clone()),
                (input.clone(), input.clone()),
                (historical_input, mixed_stage.clone()),
            ]
        );
        assert_eq!(fs::read_dir(&mixed_work)?.count(), 1);
        assert_eq!(fs::read(&mixed_stage)?, fs::read(&staged)?);
        let mut modified = raw.clone();
        *modified.last_mut().unwrap() ^= 1;
        fs::write(&packed, encode(&modified)?)?;
        declines("mismatched-compressed.nsz", &files)?;
        fs::write(&packed, encode(&raw)?)?;
        let bad_raw = temp.path().join("bad-raw.nca");
        let mut bytes = fs::read(&files[2].1)?;
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&bad_raw, &bytes)?;
        let mut damaged = files.clone();
        damaged[2].1 = bad_raw;
        declines("mismatched-raw.nsz", &damaged)?;
        assert!(
            verify_direct_nsz_with_space(
                &input,
                &helper,
                &prod,
                &AtomicBool::new(true),
                Some(0),
                true
            )
            .is_err()
        );
        assert_eq!(fs::read(&input)?, original);
        Ok(())
    }

    #[test]
    fn stage11053_ticketed_direct_budget_is_bounded() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let memory = 2 * GIB as usize;
        assert!(direct_ticketed_ncz_allowed(
            12 * GIB,
            9 * GIB,
            13 * GIB,
            memory,
            Some(u64::MAX)
        ));
        assert!(!direct_ticketed_ncz_allowed(
            12 * GIB,
            9 * GIB - 1,
            13 * GIB,
            memory,
            Some(u64::MAX)
        ));
        assert!(direct_ticketed_ncz_allowed(
            12 * GIB,
            GIB,
            13 * GIB,
            memory,
            Some(0)
        ));
        assert!(!direct_ticketed_ncz_allowed(
            16 * GIB + 1,
            16 * GIB,
            17 * GIB,
            memory,
            Some(0)
        ));
        assert!(!direct_ticketed_ncz_allowed(
            GIB,
            GIB,
            GIB,
            DIRECT_NCZ_PRESSURE_MIN_MEMORY - 1,
            Some(0)
        ));
        assert!(!direct_ticketed_ncz_allowed(0, 0, GIB, memory, Some(0)));
    }

    #[test]
    #[ignore = "requires a user-authorized multi-GiB ticket-bearing NSZ and isolated keys"]
    fn stage11053_real_ticketed_nsz_abba() -> Result<()> {
        let input = PathBuf::from(
            std::env::var_os("NSRP_STAGE4280_INPUT").context("Missing isolated QA input")?,
        );
        let entries = container::list_entries(&input, false)?;
        ensure!(
            entries
                .iter()
                .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".tik"))
        );
        ensure!(
            entries
                .iter()
                .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz"))
        );
        run_real_heavy_nsz_comparison(true)
    }

    #[test]
    #[ignore = "requires a user-authorized multi-GiB ticketless NSZ and isolated keys"]
    fn stage11023_real_heavy_nsz_pressure_route() -> Result<()> {
        run_real_heavy_nsz_comparison(false)
    }

    #[test]
    #[ignore = "requires a user-authorized multi-GiB ticketless NSZ and isolated keys"]
    fn stage11028_real_heavy_nsz_adaptive_abba() -> Result<()> {
        run_real_heavy_nsz_comparison(true)
    }

    fn run_real_heavy_nsz_comparison(adaptive: bool) -> Result<()> {
        let env_path = |name: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                std::env::var_os(name).context("Missing isolated QA argument")?,
            ))
        };
        let input = env_path("NSRP_STAGE4280_INPUT")?;
        let prod = env_path("NSRP_STAGE4280_KEYS")?;
        let root = env_path("NSRP_STAGE4280_OUTPUT")?;
        ensure!(!root.exists(), "Refusing previous QA run");
        fs::create_dir(&root)?;
        let helper = root.join("missing-helper");
        let cancel = AtomicBool::new(false);
        let source = crate::atomic_file::open_stable_input(&input)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&source)?;
        ensure!(stamp.length > 4 * 1024u64.pow(3));
        let keys = KeySet::load_with_local_title_keys(&prod)?;
        let mut reference = None;
        let mut baseline_bytes = 0;
        let schedule: &[bool] = if adaptive {
            &[false, true, true, false]
        } else {
            &[false, true]
        };
        for (i, &direct) in schedule.iter().enumerate() {
            let work = root.join(format!("run_{i}"));
            fs::create_dir(&work)?;
            let start = std::time::Instant::now();
            let path = if direct {
                if adaptive {
                    // Real normal-capacity path, never conflate the earlier
                    // simulated pressure comparison with this policy test.
                    let free = crate::disk_space::available_disk_bytes(&work)?
                        .context("Capacity unavailable")?;
                    assert!(free >= crate::disk_space::required_disk_space(baseline_bytes));
                    let prepared = prepare_merge_inputs(
                        std::slice::from_ref(&input),
                        &work,
                        1,
                        None,
                        Some((&helper, &prod)),
                        &cancel,
                        &mut |_| {},
                    )?;
                    assert_eq!(
                        prepared,
                        [(input.clone(), input.clone())],
                        "Normal-capacity input did not qualify"
                    );
                } else {
                    ensure!(
                        verify_direct_nsz_with_space(
                            &input,
                            &helper,
                            &prod,
                            &cancel,
                            Some(0),
                            false
                        )?,
                        "Pressure route requires staged recovery"
                    );
                }
                assert_eq!(fs::read_dir(&work)?.count(), 0);
                input.clone()
            } else {
                let path = work.join("prepared.nsp");
                decompress_nsz_repaired(
                    &input,
                    &path,
                    &helper,
                    &prod,
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                )?;
                baseline_bytes = fs::metadata(&path)?.len();
                path
            };
            let prepare_ms = start.elapsed().as_millis();
            let (entries, cnmts, _) =
                discover_game_metadata(&path, &work.join("metadata"), &helper, &prod, &cancel)?;
            let candidates = cnmts
                .iter()
                .cloned()
                .map(|cnmt| Candidate { source: 0, cnmt })
                .collect::<Vec<_>>();
            let members = plan_direct_merge_members(
                &candidates,
                &[SourceInfo {
                    original: input.clone(),
                    path,
                    entries,
                    cnmts,
                }],
                &cancel,
            )?;
            let output = work.join("merged.nsp");
            write_direct_merged_nsp(&output, &members, &keys, &cancel, &mut |_| {})?;
            let total_ms = start.elapsed().as_millis();
            let mut hash = Sha256::new();
            std::io::copy(&mut File::open(&output)?, &mut hash)?;
            let digest: [u8; 32] = hash.finalize().into();
            let size = fs::metadata(&output)?.len();
            let result = (digest, size, members.len());
            if let Some(expected) = reference {
                assert_eq!(result, expected);
            } else {
                reference = Some(result);
            }
            let stage = if adaptive {
                "STAGE11028_ADAPTIVE"
            } else {
                "STAGE11023_HEAVY"
            };
            println!(
                "{stage} direct={direct} encoded_bytes={} prepared_bytes={} merged_bytes={size} members={} prepare_ms={prepare_ms} total_ms={total_ms} exact=true",
                stamp.length,
                if direct { 0 } else { baseline_bytes },
                members.len()
            );
            // Keep peak QA disk use bounded even though both hashes are retained.
            fs::remove_dir_all(&work)?;
        }
        crate::atomic_file::check_stable_input(&input, &source, &stamp)?;
        Ok(())
    }

    #[test]
    #[ignore = "requires an authorized multi-GiB real NSZ and isolated QA paths"]
    fn stage11021_real_repeated_large_nsz_preparation() -> Result<()> {
        let env_path = |name: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                std::env::var_os(name).context("Missing isolated QA argument")?,
            ))
        };
        let input = env_path("NSRP_STAGE4280_INPUT")?;
        let prod = env_path("NSRP_STAGE4280_KEYS")?;
        let root = env_path("NSRP_STAGE4280_OUTPUT")?;
        ensure!(!root.exists(), "Refusing previous QA run");
        ensure!(
            fs::metadata(&input)?.len() > 4 * 1024u64.pow(3),
            "Expected multi-GiB NSZ"
        );
        fs::create_dir(&root)?;
        let helper = root.join("missing-helper.exe");
        let work = root.join("work");
        fs::create_dir(&work)?;
        let cancel = AtomicBool::new(false);
        let source = crate::atomic_file::open_stable_input(&input)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&source)?;
        let reference = root.join("reference.nsp");
        let start = std::time::Instant::now();
        decompress_nsz_repaired(
            &input,
            &reference,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        let baseline_ms = start.elapsed().as_millis();
        let start = std::time::Instant::now();
        let prepared = prepare_merge_inputs_with_policy(
            &[input.clone(), input.clone()],
            &work,
            2,
            None,
            Some((&helper, &prod)),
            &cancel,
            &mut |_| {},
            false,
        )?;
        let shared_ms = start.elapsed().as_millis();
        let stage = work.join("prepared_0.nsp");
        ensure!(
            prepared
                == [
                    (input.clone(), stage.clone()),
                    (input.clone(), stage.clone())
                ]
        );
        ensure!(fs::read_dir(&work)?.count() == 1);
        let restored = fs::metadata(&stage)?.len();
        ensure!(restored == fs::metadata(&reference)?.len());
        let hash = |path: &Path| -> Result<[u8; 32]> {
            let mut file = fs::File::open(path)?;
            let mut buffer = vec![0u8; 1024 * 1024];
            let mut digest = Sha256::new();
            loop {
                let n = std::io::Read::read(&mut file, &mut buffer)?;
                if n == 0 {
                    break;
                }
                digest.update(&buffer[..n]);
            }
            Ok(digest.finalize().into())
        };
        let expected = hash(&reference)?;
        ensure!(
            hash(&stage)? == expected,
            "Shared preparation changed restored bytes"
        );
        ensure!(
            crate::atomic_file::SourceStamp::capture(&source)? == stamp,
            "Source changed"
        );
        println!(
            "STAGE11021 repeated=2 prepared=1 restored_bytes={restored} avoided_staged_bytes={restored} baseline_single_ms={baseline_ms} shared_ms={shared_ms} exact=true"
        );
        Ok(())
    }

    #[test]
    fn stage11017_mixed_ncz_budget_is_bounded_by_bytes_fraction_and_memory() {
        const MIB: u64 = 1024 * 1024;
        for (decoded, total, available_mib, allowed) in [
            (0, 0, 0, true),
            (MIB, 8 * MIB, 32, true),
            (MIB, 8 * MIB - 1, 64, false),
            (32 * MIB, 256 * MIB, 1024, true),
            (32 * MIB, 256 * MIB, 1023, false),
            (32 * MIB + 1, 1024 * MIB, 2048, false),
            (MIB, 8 * MIB, 0, false),
        ] {
            assert_eq!(
                direct_ncz_preflight_allowed(decoded, total, available_mib * MIB as usize),
                allowed
            );
        }
    }

    #[test]
    fn stage11025_weak_compression_gate_rejects_expensive_or_unbounded_payloads() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        let memory = GIB as usize;
        assert!(!direct_ncz_weak_compression_allowed(
            255 * MIB,
            255 * MIB,
            memory
        ));
        assert!(direct_ncz_weak_compression_allowed(
            256 * MIB,
            (256 * MIB * 9).div_ceil(10),
            memory
        ));
        assert!(direct_ncz_weak_compression_allowed(
            5 * GIB,
            5 * GIB * 9 / 10,
            memory
        ));
        assert!(!direct_ncz_weak_compression_allowed(
            5 * GIB,
            5 * GIB * 9 / 10 - 1,
            memory
        ));
        assert!(!direct_ncz_weak_compression_allowed(5 * GIB, GIB, memory));
        assert!(!direct_ncz_weak_compression_allowed(
            8 * GIB + 1,
            u64::MAX,
            memory
        ));
        assert!(!direct_ncz_weak_compression_allowed(
            5 * GIB,
            5 * GIB,
            memory - 1
        ));
    }

    #[test]
    fn stage11026_repeated_prepared_metadata_is_discovered_once() -> Result<()> {
        let prepared = [
            (PathBuf::from("a.nsz"), PathBuf::from("a.nsp")),
            (PathBuf::from("b.nsp"), PathBuf::from("b.nsp")),
            (PathBuf::from("a.nsz"), PathBuf::from("a.nsp")),
        ];
        let cancel = AtomicBool::new(false);
        let mut calls = Vec::new();
        let mut progress = Vec::new();
        let sources = collect_prepared_merge_sources(
            &prepared,
            &cancel,
            |i, path| {
                calls.push((i, path.to_owned()));
                Ok((
                    vec![ContainerEntry {
                        name: format!("{i}.nca"),
                        offset: 16,
                        size: 32,
                    }],
                    Vec::new(),
                    false,
                ))
            },
            &mut |_| {},
            &mut |v| progress.push(v),
        )?;
        assert_eq!(
            calls,
            [(0, PathBuf::from("a.nsp")), (1, PathBuf::from("b.nsp"))]
        );
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0].entries, sources[2].entries);
        assert_eq!(sources[2].original, prepared[2].0);
        assert_eq!(progress.len(), 3);
        assert_eq!(progress[2], 0.20);
        cancel.store(true, Ordering::Relaxed);
        assert!(
            collect_prepared_merge_sources(
                &prepared,
                &cancel,
                |_, _| panic!("Cancelled discovery"),
                &mut |_| {},
                &mut |_| {}
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage11027_index_matches_linear_entry_precedence_and_case() -> Result<()> {
        let names = [
            "AAA.NCZ",
            "aaa.nca",
            "BBB.NCA",
            "bbb.ncz",
            "bbb.nca",
            "ccc.cnmt.ncz",
            "DDD.NCA",
            "ddd.NCA.ncz",
            "opaque.bin",
            "opaque.bin.ncz",
        ];
        let entries = names
            .into_iter()
            .enumerate()
            .map(|(i, name)| ContainerEntry {
                name: name.into(),
                offset: i as u64 * 32,
                size: 32,
            })
            .collect::<Vec<_>>();
        let cancel = AtomicBool::new(false);
        for items in [entries.clone(), entries.iter().rev().cloned().collect()] {
            let index = MergeEntryIndex::new(&items, &cancel)?;
            for wanted in [
                "aaa.nca",
                "AAA.NCA",
                "bbb.nca",
                "ccc.cnmt.nca",
                "DDD.NCA",
                "opaque.bin",
                "absent.nca",
            ] {
                assert_eq!(index.resolve(wanted), resolve_content_entry(&items, wanted));
            }
        }
        cancel.store(true, Ordering::Relaxed);
        assert!(MergeEntryIndex::new(&entries, &cancel).is_err());
        Ok(())
    }

    #[test]
    fn stage11022_workspace_pressure_gate_is_bounded_and_requires_known_capacity() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let memory = GIB as usize;
        let total = 5 * GIB;
        let required = crate::disk_space::required_disk_space(total);
        assert!(direct_ncz_pressure_allowed(
            4 * GIB,
            total,
            memory,
            Some(required - 1)
        ));
        assert!(!direct_ncz_pressure_allowed(
            4 * GIB,
            total,
            memory,
            Some(required)
        ));
        assert!(!direct_ncz_pressure_allowed(4 * GIB, total, memory, None));
        assert!(!direct_ncz_pressure_allowed(
            4 * GIB,
            total,
            memory - 1,
            Some(0)
        ));
        assert!(direct_ncz_pressure_allowed(
            8 * GIB,
            8 * GIB,
            memory,
            Some(0)
        ));
        assert!(!direct_ncz_pressure_allowed(
            8 * GIB + 1,
            9 * GIB,
            memory,
            Some(0)
        ));
        assert!(!direct_ncz_pressure_allowed(0, total, memory, Some(0)));
    }

    #[test]
    fn stage11014_preparation_workers_are_bounded_by_actual_work_and_memory() {
        const MIB: usize = 1024 * 1024;
        for (requested, count, available, want) in [
            (0, 8, 8192, 1),
            (64, 1, 8192, 1),
            (4, 8, 0, 1),
            (4, 8, 1024, 1),
            (4, 8, 1536, 2),
            (4, 8, 4096, 4),
            (64, 64, 4096, 7),
            (64, 64, 32768, 8),
        ] {
            assert_eq!(
                merge_preparation_workers(requested, count, available * MIB),
                want
            );
        }
    }

    #[test]
    #[ignore = "real ticketless NSZ preflight comparison; isolated authorized package and runtime keys required"]
    fn stage11015_real_raw_only_merge_preflight() -> Result<()> {
        use std::time::Instant;
        let env_path = |name: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                std::env::var_os(name).context("Missing isolated QA argument")?,
            ))
        };
        let input = env_path("NSRP_STAGE451_INPUT")?;
        let prod = env_path("NSRP_STAGE451_KEYS")?;
        let root = env_path("NSRP_STAGE451_OUTPUT")?;
        ensure!(!root.exists(), "Refusing previous QA run");
        fs::create_dir(&root)?;
        let helper = root.join("missing-helper.exe");
        let raw = root.join("raw-only.nsz");
        let cancel = AtomicBool::new(false);
        let source_guard = crate::atomic_file::open_stable_input(&input)?;
        let source_stamp = crate::atomic_file::SourceStamp::capture(&source_guard)?;
        decompress_nsz_repaired(
            &input,
            &raw,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        let entries = container::list_entries(&raw, false)?;
        ensure!(
            entries
                .iter()
                .all(
                    |entry| !crate::formats::name::ends_with_ascii_case(&entry.name, ".tik")
                        && !crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz")
                ),
            "Expected ticketless raw-only fixture"
        );
        let raw_size = fs::metadata(&raw)?.len();
        let digest_file = |path: &Path| -> Result<[u8; 32]> {
            let mut hash = Sha256::new();
            std::io::copy(&mut File::open(path)?, &mut hash)?;
            Ok(hash.finalize().into())
        };
        let expected = digest_file(&raw)?;
        for (run, direct) in [false, true, true, false].into_iter().enumerate() {
            let work = root.join(format!("run_{run}"));
            fs::create_dir(&work)?;
            let started = Instant::now();
            let path = if direct {
                let prepared = prepare_merge_inputs(
                    std::slice::from_ref(&raw),
                    &work,
                    4,
                    None,
                    Some((&helper, &prod)),
                    &cancel,
                    &mut |_| {},
                )?;
                assert_eq!(prepared, [(raw.clone(), raw.clone())]);
                assert_eq!(fs::read_dir(&work)?.count(), 0);
                raw.clone()
            } else {
                let out = work.join("prepared.nsp");
                decompress_nsz_repaired(
                    &raw,
                    &out,
                    &helper,
                    &prod,
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                )?;
                out
            };
            let elapsed = started.elapsed().as_millis();
            assert_eq!(digest_file(&path)?, expected);
            println!(
                "STAGE11015_RAW_ONLY direct={direct} input_bytes={raw_size} members={} staged_bytes={} elapsed_ms={elapsed} exact=true",
                entries.len(),
                if direct { 0 } else { raw_size }
            );
        }
        crate::atomic_file::check_stable_input(&input, &source_guard, &source_stamp)?;
        Ok(())
    }

    #[test]
    #[ignore = "real mixed NSZ merge comparison; isolated authorized package and runtime keys required"]
    fn stage11018_real_mixed_nsz_merge_preflight() -> Result<()> {
        use std::time::Instant;
        let env_path = |name: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                std::env::var_os(name).context("Missing isolated QA argument")?,
            ))
        };
        let input = env_path("NSRP_STAGE451_INPUT")?;
        let prod = env_path("NSRP_STAGE451_KEYS")?;
        let root = env_path("NSRP_STAGE451_OUTPUT")?;
        ensure!(!root.exists(), "Refusing previous QA run");
        fs::create_dir(&root)?;
        let helper = root.join("missing-helper.exe");
        let raw = root.join("restored.nsp");
        let mixed = root.join("mixed.nsz");
        let cancel = AtomicBool::new(false);
        let mut source = crate::atomic_file::open_stable_input(&input)?;
        let source_stamp = crate::atomic_file::SourceStamp::capture(&source)?;
        decompress_nsz_repaired(
            &input,
            &raw,
            &helper,
            &prod,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        let raw_size = fs::metadata(&raw)?.len();
        let entries = container::list_entries(&raw, false)?;
        let compressed = container::list_entries(&input, false)?;
        let expected = discover_expected_ncas(&raw, &helper, &prod, &cancel, &mut |_| {})?;
        ensure!(
            entries
                .iter()
                .all(|entry| !crate::formats::name::ends_with_ascii_case(&entry.name, ".tik")),
            "Expected a ticketless sample"
        );
        let mut plain = crate::atomic_file::open_stable_input(&raw)?;
        let mut chosen = Vec::new();
        let mut decoded_ncz = 0u64;
        let mut known_ncz = 0usize;
        let mut ncz_count = 0usize;
        let budget = DIRECT_NCZ_MAX_BYTES.min(raw_size / 8);
        for entry in &entries {
            let name = entry.name.to_ascii_lowercase();
            let candidate = name.strip_suffix(".nca").and_then(|stem| {
                let wanted = format!("{stem}.ncz");
                compressed
                    .iter()
                    .find(|entry| entry.name.eq_ignore_ascii_case(&wanted))
            });
            if let Some(ncz) = candidate
                && entry.size <= 8 * 1024 * 1024
                && decoded_ncz + entry.size <= budget
            {
                let mut decoded = Vec::new();
                decoded.try_reserve_exact(usize::try_from(entry.size)?)?;
                let size = crate::formats::ncz_stream::decompress_ncz_region_to_nca(
                    &mut source,
                    ncz.offset,
                    ncz.size,
                    &mut decoded,
                    &cancel,
                    |_, _| {},
                )?;
                ensure!(size == entry.size, "Unexpected real NCZ size");
                let mut original =
                    crate::memory_budget::try_zeroed::<u8>(usize::try_from(entry.size)?)?;
                plain.seek(SeekFrom::Start(entry.offset))?;
                plain.read_exact(&mut original)?;
                // A member whose historical counter was repaired must not
                // be used to construct this direct-qualification fixture.
                if original == decoded {
                    decoded_ncz += size;
                    ncz_count += 1;
                    known_ncz += usize::from(expected.contains_key(&name));
                    chosen.push((true, ncz));
                    continue;
                }
            }
            chosen.push((false, entry));
        }
        ensure!(
            known_ncz > 0 && ncz_count > 0,
            "Need a real compressed CNMT-authenticated member"
        );
        let names = chosen
            .iter()
            .map(|(_, entry)| entry.name.clone())
            .collect::<Vec<_>>();
        let sizes = chosen
            .iter()
            .map(|(_, entry)| entry.size)
            .collect::<Vec<_>>();
        let mut scratch = crate::memory_budget::try_zeroed::<u8>(2 * 1024 * 1024)?;
        build_from_sized_streams(&names, &sizes, &mixed, &cancel, |i, out| {
            let (encoded, entry) = chosen[i];
            let reader = if encoded { &mut source } else { &mut plain };
            copy_plain_region(reader, entry.offset, entry.size, out, &mut scratch, &cancel)
        })?;
        let mixed_stamp = crate::atomic_file::SourceStamp::capture(
            &crate::atomic_file::open_stable_input(&mixed)?,
        )?;
        let keys = KeySet::load_with_local_title_keys(&prod)?;
        let mut reference = None;
        let mut expected_members = 0usize;
        for (run, direct) in [false, true, true, false].into_iter().enumerate() {
            let work = root.join(format!("run_{run}"));
            fs::create_dir(&work)?;
            let started = Instant::now();
            let path = if direct {
                let prepared = prepare_merge_inputs(
                    std::slice::from_ref(&mixed),
                    &work,
                    4,
                    None,
                    Some((&helper, &prod)),
                    &cancel,
                    &mut |_| {},
                )?;
                assert_eq!(prepared, [(mixed.clone(), mixed.clone())]);
                assert_eq!(fs::read_dir(&work)?.count(), 0);
                mixed.clone()
            } else {
                let out = work.join("prepared.nsp");
                decompress_nsz_repaired(
                    &mixed,
                    &out,
                    &helper,
                    &prod,
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                )?;
                out
            };
            let prepare_ms = started.elapsed().as_millis();
            let (entries, cnmts, _) =
                discover_game_metadata(&path, &work.join("metadata"), &helper, &prod, &cancel)?;
            let candidates = cnmts
                .iter()
                .cloned()
                .map(|cnmt| Candidate { source: 0, cnmt })
                .collect::<Vec<_>>();
            let members = plan_direct_merge_members(
                &candidates,
                &[SourceInfo {
                    original: mixed.clone(),
                    path,
                    entries,
                    cnmts,
                }],
                &cancel,
            )?;
            let output = work.join("merged.nsp");
            write_direct_merged_nsp(&output, &members, &keys, &cancel, &mut |_| {})?;
            let elapsed = started.elapsed().as_millis();
            let mut digest = Sha256::new();
            std::io::copy(&mut File::open(&output)?, &mut digest)?;
            let hash: [u8; 32] = digest.finalize().into();
            if let Some(prior) = reference {
                assert_eq!(hash, prior);
                assert_eq!(members.len(), expected_members);
            } else {
                reference = Some(hash);
                expected_members = members.len();
            }
            println!(
                "STAGE11018_MIXED direct={direct} raw_bytes={raw_size} encoded_bytes={} ncz_count={ncz_count} known_ncz={known_ncz} decoded_ncz_bytes={decoded_ncz} members={} staged_bytes={} prepare_ms={prepare_ms} total_ms={elapsed} exact=true",
                mixed_stamp.length,
                members.len(),
                if direct { 0 } else { raw_size }
            );
        }
        crate::atomic_file::check_stable_input(&input, &source, &source_stamp)?;
        Ok(())
    }

    #[test]
    fn compressed_merge_inputs_are_predecompressed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("payload.bin");
        fs::write(&payload, b"merge-predecompression")?;
        let nsz = temp.path().join("compressed.nsz");
        build_from_paths(&[("payload.bin".to_owned(), payload)], &nsz)?;
        let plain = temp.path().join("plain.nsp");
        fs::write(&plain, b"plain-input-marker")?;
        let work = temp.path().join("work");
        fs::create_dir_all(&work)?;
        let cancel = AtomicBool::new(false);
        let mut logs = Vec::new();
        let prepared = prepare_merge_inputs(
            &[nsz.clone(), plain.clone()],
            &work,
            2,
            None,
            None,
            &cancel,
            &mut |line| logs.push(line),
        )?;
        assert_eq!(prepared.len(), 2);
        assert_eq!(prepared[0].0, nsz);
        assert_ne!(prepared[0].1, prepared[0].0);
        assert_eq!(
            prepared[0].1.extension().and_then(|ext| ext.to_str()),
            Some("nsp")
        );
        let index = Pfs0Index::parse(&prepared[0].1)?;
        assert!(index.entry("payload.bin").is_some());
        assert_eq!(prepared[1], (plain.clone(), plain));
        assert!(logs.iter().any(|line| line.contains("스레드: 1")));
        Ok(())
    }
}
