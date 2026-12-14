//! Stage35: decode compressed NCZ entries directly into the verified XCI.
//! No reconstructed NCZ->NCA scratch files, not even for small CNMT NCZs.
//! Metadata is decoded in a bounded RAM buffer before entering the builder.
//! If that metadata layout is unsupported, Stage34 remains the safe fallback.

use crate::{
    formats::{
        ncz_stream::{decompress_ncz_region_to_nca, reconstructed_nca_size},
        pfs0::Pfs0Index,
    },
    keys::KeySet,
    ops::{
        cnmt::{self, CnmtInfo},
        native_meta::{read_cnmt_from_nca_bytes, read_cnmt_from_nca_region},
        ncz_integrity::{
            ExpectedNca, NczVerification, copy_raw_member_verified_with_progress,
            prepare_verified_ncz_region, restore_verified_ncz_to_stage,
        },
        xci_output::build_xci_virtual_verified,
    },
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    io::{BufReader, BufWriter, Seek, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const DEFAULT_INFO: &[u8] = include_bytes!("../../bin/game_info_preset.ini");
// The virtual-source card-tier check below remains authoritative; this
// coarse upper bound only avoids unnecessary NCZ metadata inspection.
const MAX_CARD_SIZE: u64 = 32 * 1024 * 1024 * 1024;
const CARD_HEADROOM: u64 = 8 * 1024 * 1024;
const MAX_IN_MEMORY_META_NCA: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct VirtualEntry {
    name: String,
    offset: u64,
    encoded_len: u64,
    decoded_len: u64,
    is_ncz: bool,
}

fn is_cancelled(cancel: &AtomicBool) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    Ok(())
}

/// Keep the eligibility policy independent from the output writer. Only a
/// missing delta fragment in a ticketless package can be omitted. Present
/// entries, contradictory CNMT references and absent digests fail closed.
fn expected_streamed_members(
    cnmts: &[CnmtInfo],
    available: &HashMap<String, u64>,
    ticketless: bool,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(String),
) -> Result<Option<HashMap<String, ExpectedNca>>> {
    let mut expected = HashMap::<String, ExpectedNca>::new();
    for cnmt in cnmts {
        is_cancelled(cancel)?;
        for content in &cnmt.contents {
            is_cancelled(cancel)?;
            let name = format!("{}.nca", content.nca_id).to_ascii_lowercase();
            // A complete update may omit delta fragments while retaining
            // their signed CNMT records. Match merge's omission policy only
            // on ticketless inputs; present fragments remain authenticated.
            if !available.contains_key(&name)
                && cnmt::may_omit_absent_delta(cnmt.meta_type, ticketless, content)
            {
                continue;
            }
            if available.get(&name) != Some(&content.size) {
                log(format!(
                    "NSZ→XCI: CNMT 필수 NCA 누락/크기 불일치({name}), 기존 경로 사용"
                ));
                return Ok(None);
            }
            if content.hash == [0; 32] || content.size == 0 {
                return Ok(None);
            }
            let candidate = ExpectedNca {
                hash: content.hash,
                size: content.size,
                title_id: Some(cnmt.title_id.clone()),
            };
            if let Some(previous) = expected.insert(name.clone(), candidate.clone())
                && previous != candidate
            {
                log(format!(
                    "NSZ→XCI: 중복 NCA CNMT 참조 불일치({name}), 기존 경로 사용"
                ));
                return Ok(None);
            }
        }
    }

    Ok(Some(expected))
}

/// Conservative eligibility gate: preserve custom card layouts and metadata
/// requiring another native path by returning false before the XCI publisher.
/// A corrupted NCZ or I/O failure is never treated as a format fallback.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_streamed_nsz_to_xci(
    input: &Path,
    output: &Path,
    resource_dir: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<bool> {
    is_cancelled(cancel)?;
    let preset = super::convert::game_info_preset_data(resource_dir)?;
    if preset != DEFAULT_INFO {
        return Ok(false);
    }
    let file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let file_size = stamp.length;
    let mut input_reader = BufReader::with_capacity(1024 * 1024, file);
    let index = Pfs0Index::parse_reader(&mut input_reader, 0, file_size)
        .context("NSZ streaming: invalid PFS0")?;
    let ticketless = !index
        .entries
        .iter()
        .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".tik"));
    let mut entries = Vec::<VirtualEntry>::new();
    let mut seen_names = HashSet::new();
    let mut decoded_total = 0u64;
    let mut encoded_total = 0u64;
    for entry in &index.entries {
        is_cancelled(cancel)?;
        let lower = entry.name.to_ascii_lowercase();
        let is_ncz = lower.ends_with(".ncz");
        if !is_ncz && !lower.ends_with(".nca") {
            continue;
        }
        let name = if is_ncz {
            let (base, _) = entry
                .name
                .rsplit_once('.')
                .context("NCZ filename missing extension")?;
            format!("{base}.nca")
        } else {
            entry.name.clone()
        };
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Ok(false);
        }
        let offset = index
            .data_start
            .checked_add(entry.offset)
            .context("NSZ region offset overflow")?;
        ensure!(
            offset
                .checked_add(entry.size)
                .is_some_and(|end| end <= file_size),
            "NSZ NCA/NCZ region outside source container"
        );
        let decoded_len = if is_ncz {
            reconstructed_nca_size(&mut input_reader, offset, entry.size)?
        } else {
            entry.size
        };
        decoded_total = decoded_total
            .checked_add(decoded_len)
            .context("Native XCI size overflow")?;
        encoded_total = encoded_total
            .checked_add(entry.size)
            .context("NSZ encoded NCA size overflow")?;
        entries.push(VirtualEntry {
            name,
            offset,
            encoded_len: entry.size,
            decoded_len,
            is_ncz,
        });
    }
    if entries.is_empty() || decoded_total > MAX_CARD_SIZE - CARD_HEADROOM - 0xF000 {
        return Ok(false);
    }
    let virtual_sources = entries
        .iter()
        .map(|entry| (entry.name.clone(), entry.decoded_len))
        .collect::<Vec<_>>();
    // Verify cardinality, unique safe filenames, card-size tier, and preset
    // before doing any full NCZ decoding.
    if !crate::ops::native_xci::supports_virtual_sources(&virtual_sources, &preset)? {
        return Ok(false);
    }

    let mut cnmts = Vec::<CnmtInfo>::new();
    let mut meta_in_memory = 0usize;
    for entry in &entries {
        is_cancelled(cancel)?;
        if !entry.name.to_ascii_lowercase().ends_with(".cnmt.nca") {
            continue;
        }
        let raw = if entry.is_ncz {
            // An unbounded metadata NCZ must go through Stage34's proven
            // disk-backed native metadata fallback.
            if entry.decoded_len > MAX_IN_MEMORY_META_NCA {
                return Ok(false);
            }
            let mut decoded = Vec::with_capacity(usize::try_from(entry.decoded_len)?);
            let written = decompress_ncz_region_to_nca(
                &mut input_reader,
                entry.offset,
                entry.encoded_len,
                &mut decoded,
                cancel,
                |_, _| {},
            )?;
            ensure!(
                written == entry.decoded_len && decoded.len() as u64 == written,
                "NCZ metadata reconstruction length mismatch"
            );
            meta_in_memory += 1;
            read_cnmt_from_nca_bytes(&decoded, keys)
        } else {
            read_cnmt_from_nca_region(input, entry.offset, entry.decoded_len, keys)
        };
        // If this encrypted metadata section is not supported natively,
        // Stage34 retains the established disk-backed native fallback.
        match raw.and_then(|raw| cnmt::parse_cnmt(&raw, entry.name.clone())) {
            Ok(cnmt) => cnmts.push(cnmt),
            Err(err) => {
                is_cancelled(cancel)?;
                log(format!(
                    "NSZ→XCI: 스트리밍 메타데이터 미지원({err:#}), 기존 검증 경로로 처리"
                ));
                return Ok(false);
            }
        }
    }
    if cnmts.is_empty() {
        return Ok(false);
    }
    let available = entries
        .iter()
        .map(|entry| (entry.name.to_ascii_lowercase(), entry.decoded_len))
        .collect::<HashMap<_, _>>();
    let Some(expected) = expected_streamed_members(&cnmts, &available, ticketless, cancel, log)?
    else {
        return Ok(false);
    };

    let mut verified = 0usize;
    let mut legacy_verified = 0usize;
    let mut decoded_nczs = 0usize;
    let mut encoded_done = 0u64;
    let largest_raw = entries
        .iter()
        .filter(|entry| !entry.is_ncz)
        .map(|entry| entry.decoded_len)
        .max()
        .unwrap_or(0);
    let mut scratch =
        crate::memory_budget::try_zeroed::<u8>(largest_raw.clamp(1, 2 * 1024 * 1024) as usize)?;
    crate::atomic_file::ensure_distinct_output([input], output)?;
    crate::atomic_file::check_stable_input(input, input_reader.get_ref(), &stamp)?;
    let expected_lengths = virtual_sources.clone();
    let built = build_xci_virtual_verified(
        output,
        &expected_lengths,
        &virtual_sources,
        &preset,
        cancel,
        |index, out, _staged| {
            is_cancelled(cancel)?;
            let entry = &entries[index];
            let expected = expected.get(&entry.name.to_ascii_lowercase());
            let start = out.stream_position()?;
            if entry.is_ncz {
                let prepared = prepare_verified_ncz_region(
                    &mut input_reader,
                    entry.offset,
                    entry.encoded_len,
                    expected,
                    cancel,
                )?;
                let mut direct = BufWriter::with_capacity(0, &mut *out);
                let (written, verification) = restore_verified_ncz_to_stage(
                    &mut input_reader,
                    prepared,
                    &mut direct,
                    expected,
                    Some(keys),
                    cancel,
                    |current, total| {
                        let part = if total == 0 {
                            1.0
                        } else {
                            (current as f32 / total as f32).clamp(0.0, 1.0)
                        };
                        progress(
                            0.05 + ((encoded_done as f32 + entry.encoded_len as f32 * part)
                                / encoded_total.max(1) as f32)
                                * 0.65,
                        );
                    },
                )?;
                ensure!(
                    written == entry.decoded_len,
                    "Streamed NCZ->XCI NCA length mismatch: {}",
                    entry.name
                );
                direct.flush()?;
                decoded_nczs += 1;
                if let Some(result) = verification {
                    if result != NczVerification::Exact {
                        legacy_verified += 1;
                    }
                    verified += 1;
                }
            } else {
                let mut direct = BufWriter::with_capacity(0, &mut *out);
                let verification = copy_raw_member_verified_with_progress(
                    &mut input_reader,
                    entry.offset,
                    entry.decoded_len,
                    &mut direct,
                    expected,
                    Some(keys),
                    &mut scratch,
                    cancel,
                    &mut |current, _| {
                        progress(
                            0.05 + ((encoded_done + current) as f64 / encoded_total.max(1) as f64
                                * 0.65) as f32,
                        );
                    },
                )?;
                direct.flush()?;
                if let Some(result) = verification {
                    if result != NczVerification::Exact {
                        legacy_verified += 1;
                    }
                    verified += 1;
                }
            }
            // The decoder or header-repair routine may use secondary file
            // handles. HFS0 only hashes the NCA prefix after we return.
            let expected_end = start
                .checked_add(entry.decoded_len)
                .context("XCI decoded position overflow")?;
            ensure!(
                out.stream_position()? == expected_end,
                "Native XCI entry cursor did not end after the decoded NCA"
            );
            crate::atomic_file::check_stable_input(input, input_reader.get_ref(), &stamp)?;
            crate::atomic_file::ensure_distinct_output([input], output)?;
            encoded_done += entry.encoded_len;
            progress(0.05 + (encoded_done as f32 / encoded_total.max(1) as f32) * 0.65);
            Ok(())
        },
    )?;
    if built {
        progress(0.72);
        log(format!(
            "NSZ→XCI: NCZ 임시 NCA 0개 직접 스트리밍 완료 (중간 NSP 없음, NCZ {decoded_nczs}개, RAM CNMT {meta_in_memory}개, 가상 헤더 SHA 검증 {legacy_verified}개, CNMT NCA SHA {verified}개 검증)"
        ));
    }
    Ok(built)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::pfs0::build_from_paths;
    use std::fs;

    fn empty_keys() -> KeySet {
        KeySet {
            prod: HashMap::new(),
            title: HashMap::new(),
        }
    }

    #[test]
    fn stage11035_ticketless_delta_omission_keeps_all_required_content_verified() -> Result<()> {
        use crate::ops::cnmt::{CnmtContent, ContentMetaType};
        let content = |id: &str, kind: u8| CnmtContent {
            hash: [kind; 32],
            nca_id: id.into(),
            size: 4096,
            content_type: kind,
        };
        let required = content("00112233445566778899aabbccddeeff", 1);
        let delta = content("ffeeddccbbaa99887766554433221100", 6);
        let required_name = format!("{}.nca", required.nca_id);
        let delta_name = format!("{}.nca", delta.nca_id);
        let cnmt = CnmtInfo {
            cnmt_nca_name: "meta.cnmt.nca".into(),
            title_id: "0100000000000800".into(),
            version: 65536,
            meta_type: ContentMetaType::Update,
            required_system_version: 0,
            contents: vec![required.clone(), delta.clone()],
            raw: Vec::new(),
        };
        let mut available = HashMap::from([(required_name.clone(), required.size)]);
        let cancel = AtomicBool::new(false);
        let check = |cnmts: &[CnmtInfo], sizes: &HashMap<String, u64>, ticketless| {
            expected_streamed_members(cnmts, sizes, ticketless, &cancel, &mut |_| {})
        };
        let map = check(std::slice::from_ref(&cnmt), &available, true)?
            .expect("optional delta may be absent");
        assert_eq!(map.len(), 1);
        assert_eq!(map[&required_name].hash, required.hash);
        assert!(check(std::slice::from_ref(&cnmt), &available, false)?.is_none());
        assert!(check(std::slice::from_ref(&cnmt), &HashMap::new(), true)?.is_none());
        for meta_type in [
            ContentMetaType::Base,
            ContentMetaType::Dlc,
            ContentMetaType::Other(0),
        ] {
            let mut invalid = cnmt.clone();
            invalid.meta_type = meta_type;
            assert!(check(&[invalid], &available, true)?.is_none());
        }
        let mut invalid = cnmt.clone();
        invalid.contents[1].hash = [0; 32];
        assert!(check(&[invalid], &available, true)?.is_none());
        let mut invalid = cnmt.clone();
        invalid.contents[1].size = 0;
        assert!(check(&[invalid], &available, true)?.is_none());
        available.insert(delta_name.clone(), delta.size - 1);
        assert!(check(std::slice::from_ref(&cnmt), &available, true)?.is_none());
        available.insert(delta_name.clone(), delta.size);
        let map = check(std::slice::from_ref(&cnmt), &available, true)?
            .expect("present delta must be verified");
        assert_eq!(map[&delta_name].hash, delta.hash);
        let mut conflicting = cnmt.clone();
        conflicting.contents[1].hash = [7; 32];
        assert!(check(&[cnmt.clone(), conflicting], &available, true)?.is_none());
        let mut invalid = cnmt.clone();
        invalid.contents[0].hash = [0; 32];
        assert!(check(&[invalid], &available, true)?.is_none());
        cancel.store(true, Ordering::Relaxed);
        assert!(check(&[cnmt], &available, true).is_err());
        Ok(())
    }

    #[test]
    fn missing_cnmt_falls_back_without_writing_an_xci_or_temp_nca() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut inputs = Vec::new();
        for n in 0..4u8 {
            let path = temp.path().join(format!("blob{n}"));
            fs::write(&path, vec![n; 384 * 1024])?;
            inputs.push((format!("{n:032x}.nca"), path));
        }
        let nsz = temp.path().join("plain.nsz");
        build_from_paths(&inputs, &nsz)?;
        let old = temp.path().join("old.xci");
        fs::write(&old, b"original output")?;
        assert!(!try_streamed_nsz_to_xci(
            &nsz,
            &old,
            temp.path(),
            &empty_keys(),
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |_| {}
        )?);
        assert_eq!(fs::read(&old)?, b"original output");
        assert_eq!(fs::read_dir(temp.path())?.count(), 6);
        Ok(())
    }

    #[test]
    fn cancelled_virtual_conversion_preserves_existing_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let old = temp.path().join("old.xci");
        fs::write(&old, b"original output")?;
        let input = temp.path().join("empty.nsz");
        fs::write(&input, b"broken")?;
        assert!(
            try_streamed_nsz_to_xci(
                &input,
                &old,
                temp.path(),
                &empty_keys(),
                &AtomicBool::new(true),
                &mut |_| {},
                &mut |_| {}
            )
            .is_err()
        );
        assert_eq!(fs::read(&old)?, b"original output");
        Ok(())
    }

    #[test]
    fn invalid_container_cannot_replace_existing_xci() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let old = temp.path().join("old.xci");
        fs::write(&old, b"original output")?;
        let input = temp.path().join("bad.nsz");
        fs::write(&input, b"bad NSZ")?;
        assert!(
            try_streamed_nsz_to_xci(
                &input,
                &old,
                temp.path(),
                &empty_keys(),
                &AtomicBool::new(false),
                &mut |_| {},
                &mut |_| {}
            )
            .is_err()
        );
        assert_eq!(fs::read(&old)?, b"original output");
        Ok(())
    }
}
