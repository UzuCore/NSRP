//! Stage 38: synthetic encrypted CNMT inside actual PFS0/HFS0 NCZ entries.
//! No user games, Nintendo keys or external tools are used for these tests.

use super::*;
use crate::{
    crypto::{aes_ecb_encrypt_block, nca_ctr_xcrypt_range, nca_xts_transform},
    formats::{
        hfs0,
        nca::{NCA_XTS_HEADER_SIZE, make_ncz_plan_from_reader},
        ncz::{ENC_AES_CTR, ENC_XTS, NCZ_HEADER_SIZE},
        ncz_stream::write_nca_region_to_ncz,
        pfs0::build_from_paths,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Cursor, Read, Seek},
};

// Independent streaming comparison of complete encrypted NCA members.
// Keep only one digest per member; no ROM-sized allocation.
fn large_nca_snapshot(
    paths: &[PathBuf],
) -> Result<std::collections::BTreeMap<String, (u64, [u8; 32])>> {
    large_member_snapshot(paths, true)
}

fn large_member_snapshot(
    paths: &[PathBuf],
    nca_only: bool,
) -> Result<std::collections::BTreeMap<String, (u64, [u8; 32])>> {
    let mut records = std::collections::BTreeMap::new();
    let mut buffer = vec![0; 4 * 1024 * 1024];
    for path in paths {
        let mut reader = File::open(path)?;
        for entry in crate::ops::container::list_entries(path, true)? {
            let name = entry.name.to_ascii_lowercase();
            if nca_only && !name.ends_with(".nca") {
                continue;
            }
            reader.seek(std::io::SeekFrom::Start(entry.offset))?;
            let mut left = entry.size;
            let mut digest = Sha256::new();
            while left != 0 {
                let n = left.min(buffer.len() as u64) as usize;
                reader.read_exact(&mut buffer[..n])?;
                digest.update(&buffer[..n]);
                left -= n as u64;
            }
            let record = (entry.size, digest.finalize().into());
            if let Some(old) = records.insert(name, record) {
                assert_eq!(old, record, "Duplicate NCA content differs");
            }
        }
    }
    ensure!(!records.is_empty(), "No package member to compare");
    Ok(records)
}

fn stage4500_read_env_path(key: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os(key).context("Missing isolated QA argument")?,
    ))
}

fn stage4500_hash_region(
    reader: &mut (impl Read + Seek),
    base: u64,
    size: u64,
) -> Result<[u8; 32]> {
    reader.seek(std::io::SeekFrom::Start(base))?;
    let mut hash = Sha256::new();
    let bytes = std::io::copy(&mut reader.take(size), &mut hash)?;
    ensure!(bytes == size, "Reference region truncated");
    Ok(hash.finalize().into())
}

#[test]
#[ignore = "real NCZ I/O benchmark; requires an isolated writable QA directory"]
fn stage4510_real_decode_region_io() -> Result<()> {
    use crate::formats::ncz_stream::decompress_ncz_region_to_nca;
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let root = stage4500_read_env_path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing previous QA workspace");
    fs::create_dir_all(&root)?;
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    let member = crate::ops::container::list_entries(&input, true)?
        .into_iter()
        .filter(|entry| entry.name.to_ascii_lowercase().ends_with(".ncz"))
        .max_by_key(|entry| entry.size)
        .context("Missing actual NCZ")?;
    ensure!(member.size > 1024 * 1024 * 1024, "Select a multi-GiB NCZ");
    let mut reader = guard;
    let mut out = tempfile::tempfile_in(&root)?;
    let cancel = AtomicBool::new(false);
    let started = std::time::Instant::now();
    let decoded = decompress_ncz_region_to_nca(
        &mut reader,
        member.offset,
        member.size,
        &mut out,
        &cancel,
        |_, _| {},
    )?;
    let decode_ms = started.elapsed().as_millis();
    let started = std::time::Instant::now();
    out.sync_all()?;
    let sync_ms = started.elapsed().as_millis();
    assert_eq!(out.metadata()?.len(), decoded);
    let digest = stage4500_hash_region(&mut out, 0, decoded)?;
    println!(
        "STAGE4510_IO encoded_bytes={} decoded_bytes={decoded} decode_ms={decode_ms} sync_ms={sync_ms} sha256={}",
        member.size,
        hex::encode(digest)
    );
    drop(out);
    crate::atomic_file::check_stable_input(&input, &reader, &stamp)?;
    Ok(())
}

#[test]
#[ignore = "real authorized raw NCA high-level codec matrix"]
fn stage4540_real_high_level_nca_roundtrip() -> Result<()> {
    use crate::formats::ncz_stream::{
        decompress_ncz_region_to_nca, write_nca_region_to_ncz_unhashed,
    };
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let prod = stage4500_read_env_path("NSRP_STAGE4280_KEYS")?;
    let root = stage4500_read_env_path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing previous QA workspace");
    fs::create_dir_all(&root)?;
    let level = std::env::var("NSRP_STAGE4540_LEVEL")?.parse::<i32>()?;
    ensure!((18..=22).contains(&level), "High-level matrix only");
    let block = std::env::var("NSRP_STAGE4540_MODE").as_deref() == Ok("block");
    let long = std::env::var("NSRP_STAGE4540_LONG").as_deref() == Ok("1");
    let threads = 16usize;
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    keys.add_ticket_keys_from_nsp(&input)?;
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    let mut reader = std::io::BufReader::with_capacity(2 * 1024 * 1024, guard);
    let index = crate::formats::pfs0::Pfs0Index::parse_reader(&mut reader, 0, stamp.length)?;
    let mut eligible = index
        .entries
        .iter()
        .filter(|e| {
            e.name.to_ascii_lowercase().ends_with(".nca")
                && (8 * 1024 * 1024..=64 * 1024 * 1024).contains(&e.size)
        })
        .collect::<Vec<_>>();
    eligible.sort_by_key(|e| e.size);
    let mut selected = None;
    for entry in eligible {
        let base = index.data_start + entry.offset;
        reader.seek(std::io::SeekFrom::Start(base))?;
        let mut header = vec![0; NCZ_HEADER_SIZE];
        reader.read_exact(&mut header)?;
        if let Ok(plan) = make_ncz_plan_from_reader(&mut reader, base, entry.size, &header, &keys) {
            selected = Some((base, entry.size, plan));
            break;
        }
    }
    let (base, size, plan) = selected.context("No actual 8..64MiB compressible NCA")?;
    let reference = stage4500_hash_region(&mut reader, base, size)?;
    let mut compressed = tempfile::tempfile_in(&root)?;
    let cancel = AtomicBool::new(false);
    let started = std::time::Instant::now();
    write_nca_region_to_ncz_unhashed(
        &mut reader,
        base,
        size,
        &plan,
        &mut compressed,
        level,
        threads,
        block,
        long,
        &cancel,
        |_, _| {},
    )?;
    let encode_ms = started.elapsed().as_millis();
    let encoded_size = compressed.metadata()?.len();
    let mut restored = tempfile::tempfile_in(&root)?;
    let started = std::time::Instant::now();
    let decoded = decompress_ncz_region_to_nca(
        &mut compressed,
        0,
        encoded_size,
        &mut restored,
        &cancel,
        |_, _| {},
    )?;
    let decode_ms = started.elapsed().as_millis();
    assert_eq!(decoded, size);
    assert_eq!(restored.metadata()?.len(), size);
    assert_eq!(stage4500_hash_region(&mut restored, 0, decoded)?, reference);
    println!(
        "STAGE4540_REAL_NCA level={level} block={block} long={long} input_bytes={size} output_bytes={encoded_size} encode_ms={encode_ms} decode_ms={decode_ms} sha256={} exact=true",
        hex::encode(reference)
    );
    crate::atomic_file::check_stable_input(&input, reader.get_ref(), &stamp)?;
    Ok(())
}

/// Compare the existing full-overlap MT policy with a smaller overlap on
/// the same authorized real NCA prefix. The benchmark never changes the
/// production policy or writes decrypted input to disk.
#[test]
#[ignore = "real Level 22 MT scheduling experiment; requires local authorized ROM and keys"]
fn stage11009_real_level22_overlap_matrix() -> Result<()> {
    use crate::formats::nca::CryptoSpanIndex;
    use std::{io::Write, time::Instant};
    use zstd::zstd_safe::CParameter;
    const MIB: usize = 1024 * 1024;
    const BODY: usize = 96 * MIB;
    ensure!(
        crate::memory_budget::available_memory_bytes() >= 3 * 1024 * MIB,
        "Insufficient benchmark memory headroom"
    );
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let prod = stage4500_read_env_path("NSRP_STAGE4280_KEYS")?;
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    keys.add_ticket_keys_from_nsp(&input)?;
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    let mut reader = std::io::BufReader::with_capacity(2 * MIB, guard);
    let index = crate::formats::pfs0::Pfs0Index::parse_reader(&mut reader, 0, stamp.length)?;
    let mut selected = None;
    for entry in index.entries.iter().filter(|entry| {
        entry.name.to_ascii_lowercase().ends_with(".nca")
            && entry.size >= (NCZ_HEADER_SIZE + BODY) as u64
    }) {
        let base = index
            .data_start
            .checked_add(entry.offset)
            .context("Benchmark base overflow")?;
        reader.seek(std::io::SeekFrom::Start(base))?;
        let mut header = vec![0; NCZ_HEADER_SIZE];
        reader.read_exact(&mut header)?;
        if let Ok(plan) = make_ncz_plan_from_reader(&mut reader, base, entry.size, &header, &keys) {
            selected = Some((base, entry.size, plan));
            break;
        }
    }
    let (base, size, plan) = selected.context("No eligible large NCA")?;
    let mut body = crate::memory_budget::try_zeroed::<u8>(BODY)?;
    reader.seek(std::io::SeekFrom::Start(base + NCZ_HEADER_SIZE as u64))?;
    reader.read_exact(&mut body)?;
    CryptoSpanIndex::new(&plan.crypto_spans, size)?.apply(&mut body, NCZ_HEADER_SIZE as u64)?;
    let expected = Sha256::digest(&body);
    let make_encoder = |small: bool| -> Result<_> {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 22)?;
        encoder.set_pledged_src_size(Some(BODY as u64))?;
        encoder.include_contentsize(false)?;
        encoder.window_log(25)?;
        encoder.multithread(2)?;
        encoder.set_parameter(CParameter::JobSize(
            ((if small { 16 } else { 32 }) * MIB) as u32,
        ))?;
        if small {
            encoder.set_parameter(CParameter::OverlapSizeLog(8))?;
        }
        Ok(encoder)
    };
    for small in [false, true] {
        let start = Instant::now();
        let mut encoder = make_encoder(small)?;
        for bytes in body.chunks(MIB) {
            encoder.write_all(bytes)?;
        }
        let encoded = encoder.finish()?;
        let elapsed = start.elapsed();
        let mut decoded = zstd::stream::read::Decoder::new(encoded.as_slice())?;
        let mut hash = Sha256::new();
        assert_eq!(std::io::copy(&mut decoded, &mut hash)?, BODY as u64);
        assert_eq!(hash.finalize(), expected);
        println!(
            "STAGE11009_FULL small={small} input_bytes={BODY} output_bytes={} elapsed_ms={} exact=true",
            encoded.len(),
            elapsed.as_millis()
        );
    }
    for small in [false, true, true, false] {
        let mut encoder = make_encoder(small)?;
        for bytes in body[..65 * MIB].chunks(MIB) {
            encoder.write_all(bytes)?;
        }
        let start = Instant::now();
        drop(encoder);
        println!(
            "STAGE11009_CANCEL small={small} accepted_bytes={} teardown_ms={}",
            65 * MIB,
            start.elapsed().as_millis()
        );
    }
    crate::atomic_file::check_stable_input(&input, reader.get_ref(), &stamp)?;
    Ok(())
}

#[test]
#[ignore = "real complete NSZ->NSP->high-level NSZ->NSP matrix"]
fn stage4550_real_high_level_package_roundtrip() -> Result<()> {
    use crate::ops::compress::{CompressOptions, compress_nsp, decompress_nsz_repaired};
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let prod = stage4500_read_env_path("NSRP_STAGE4280_KEYS")?;
    let root = stage4500_read_env_path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing previous QA workspace");
    fs::create_dir_all(&root)?;
    let level = std::env::var("NSRP_STAGE4540_LEVEL")?.parse::<i32>()?;
    ensure!((18..=22).contains(&level), "High-level matrix only");
    let block_mode = std::env::var("NSRP_STAGE4540_MODE").as_deref() == Ok("block");
    let long_mode = std::env::var("NSRP_STAGE4540_LONG").as_deref() == Ok("1");
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    let cancel = AtomicBool::new(false);
    let reference = root.join("reference.nsp");
    let nsz = root.join("high.nsz");
    let restored = root.join("restored.nsp");
    let nohelper = root.join("missing-helper");
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    decompress_nsz_repaired(
        &input,
        &reference,
        &nohelper,
        &prod,
        &cancel,
        &mut |_| {},
        &mut |_| {},
    )?;
    let expected = large_member_snapshot(std::slice::from_ref(&reference), false)?;
    let mut last = 0;
    let started = std::time::Instant::now();
    let stats = compress_nsp(
        &reference,
        &nsz,
        &mut keys,
        &CompressOptions {
            level,
            threads: std::env::var("NSRP_TEST_HIGH_PACKAGE_THREADS")
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|&value| value > 0)
                .unwrap_or(16),
            block_mode,
            long_mode,
        },
        &cancel,
        &mut |p| {
            let percent = (p.clamp(0.0, 1.0) * 100.0) as u32;
            if percent >= last + 10 {
                last = percent;
                println!("HIGH_PACKAGE_ENCODE {percent}%");
            }
        },
        &mut |_| {},
    )?;
    let encode_ms = started.elapsed().as_millis();
    ensure!(stats.ncz_count > 0, "No actual NCA compression");
    let started = std::time::Instant::now();
    decompress_nsz_repaired(
        &nsz,
        &restored,
        &nohelper,
        &prod,
        &cancel,
        &mut |_| {},
        &mut |_| {},
    )?;
    let decode_ms = started.elapsed().as_millis();
    assert_eq!(
        expected,
        large_member_snapshot(std::slice::from_ref(&restored), false)?
    );
    println!(
        "STAGE4550_REAL_PACKAGE level={level} block={block_mode} long={long_mode} input_bytes={} output_bytes={} restored_bytes={} members={} ncz={} encode_ms={encode_ms} decode_ms={decode_ms} exact=true",
        fs::metadata(&reference)?.len(),
        stats.output_size,
        fs::metadata(&restored)?.len(),
        expected.len(),
        stats.ncz_count
    );
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    Ok(())
}

#[test]
#[ignore = "authorized multi-GiB ticketless NSZ and dedicated empty QA workspace"]
fn stage11036_real_ticketless_direct_xci_abba() -> Result<()> {
    use crate::ops::{
        compress::decompress_nsz_repaired, convert::build_xci_from_nsp,
        nsz_xci_stream::try_streamed_nsz_to_xci,
    };
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let prod = stage4500_read_env_path("NSRP_STAGE4280_KEYS")?;
    let root = stage4500_read_env_path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing previous QA workspace");
    fs::create_dir(&root)?;
    let resources = root.join("resources");
    fs::create_dir(&resources)?;
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(
        stamp.length > 4u64 << 30,
        "Select authorized multi-GiB input"
    );
    let keys = KeySet::load_with_local_title_keys(&prod)?;
    let cancel = AtomicBool::new(false);
    let entries = crate::ops::container::list_entries(&input, false)?;
    ensure!(
        !entries
            .iter()
            .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".tik")),
        "Ticket-bearing fixture not qualified"
    );
    let mut reference = None;
    for (index, direct) in [false, true, true, false].into_iter().enumerate() {
        let dir = root.join(format!("run-{index}"));
        fs::create_dir(&dir)?;
        let xci = dir.join("output.xci");
        let nsp = dir.join("intermediate.nsp");
        let started = std::time::Instant::now();
        let staged_bytes = if direct {
            ensure!(
                try_streamed_nsz_to_xci(
                    &input,
                    &xci,
                    &resources,
                    &keys,
                    &cancel,
                    &mut |_| {},
                    &mut |line| println!("DIRECT_XCI {line}")
                )?,
                "Direct path declined fixture"
            );
            ensure!(
                !nsp.exists() && fs::read_dir(&dir)?.count() == 1,
                "Unexpected direct intermediate"
            );
            0
        } else {
            decompress_nsz_repaired(
                &input,
                &nsp,
                &resources.join("missing-helper"),
                &prod,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            )?;
            build_xci_from_nsp(&nsp, &xci, &resources, &prod, &cancel, &mut |_| {})?;
            fs::metadata(&nsp)?.len()
        };
        let elapsed_ms = started.elapsed().as_millis();
        let output_bytes = fs::metadata(&xci)?.len();
        let members = large_nca_snapshot(std::slice::from_ref(&xci))?;
        if !direct {
            assert_eq!(members, large_nca_snapshot(std::slice::from_ref(&nsp))?);
        }
        if let Some(previous) = &reference {
            assert_eq!(previous, &members);
        } else {
            reference = Some(members.clone());
        }
        println!(
            "STAGE11036_DIRECT_XCI direct={direct} input_bytes={} staged_bytes={staged_bytes} output_bytes={output_bytes} members={} elapsed_ms={elapsed_ms} exact=true",
            stamp.length,
            members.len()
        );
        fs::remove_dir_all(dir)?;
    }
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    Ok(())
}

#[test]
#[ignore = "full maximum real NSP roundtrip with isolated output and user-owned fixtures"]
fn stage5800_real_max_raw_package_roundtrip() -> Result<()> {
    use crate::ops::compress::{CompressOptions, compress_nsp, decompress_nsz_repaired};
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let prod = stage4500_read_env_path("NSRP_STAGE4280_KEYS")?;
    let root = stage4500_read_env_path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing previous QA workspace");
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(stamp.length > (10u64 << 30), "Need maximum raw NSP fixture");
    let level = std::env::var("NSRP_STAGE4540_LEVEL")?.parse::<i32>()?;
    ensure!((1..=22).contains(&level), "Invalid compression level");
    let block = std::env::var("NSRP_STAGE4540_MODE").as_deref() == Ok("block");
    let long = std::env::var("NSRP_STAGE4540_LONG").as_deref() == Ok("1");
    let cancel = AtomicBool::new(false);
    fs::create_dir_all(&root)?;
    let expected = large_member_snapshot(std::slice::from_ref(&input), false)?;
    let encoded = root.join("maximum.nsz");
    let restored = root.join("maximum-restored.nsp");
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let mut last = 0;
    let started = std::time::Instant::now();
    let stats = compress_nsp(
        &input,
        &encoded,
        &mut keys,
        &CompressOptions {
            level,
            threads: 4,
            block_mode: block,
            long_mode: long,
        },
        &cancel,
        &mut |p| {
            let percent = (p.clamp(0.0, 1.0) * 100.0) as u32;
            if percent >= last + 10 {
                last = percent;
                println!("MAX_PACKAGE_ENCODE {percent}%");
            }
        },
        &mut |_| {},
    )?;
    let encode_ms = started.elapsed().as_millis();
    ensure!(stats.ncz_count > 0, "No actual NCA compression");
    let started = std::time::Instant::now();
    decompress_nsz_repaired(
        &encoded,
        &restored,
        &root.join("missing-helper"),
        &prod,
        &cancel,
        &mut |_| {},
        &mut |_| {},
    )?;
    let decode_ms = started.elapsed().as_millis();
    assert_eq!(
        expected,
        large_member_snapshot(std::slice::from_ref(&restored), false)?
    );
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    println!(
        "STAGE5800_MAX_ROUNDTRIP level={level} block={block} long={long} input_bytes={} output_bytes={} restored_bytes={} members={} ncz={} encode_ms={encode_ms} decode_ms={decode_ms} exact=true",
        stamp.length,
        stats.output_size,
        fs::metadata(&restored)?.len(),
        expected.len(),
        stats.ncz_count
    );
    Ok(())
}

#[test]
#[ignore = "real ROM high-level encode and decode cancellation; isolated output only"]
fn stage4720_real_high_compression_cancel() -> Result<()> {
    use crate::ops::compress::{CompressOptions, compress_nsp, decompress_nsz_repaired};
    let input = stage4500_read_env_path("NSRP_STAGE4280_INPUT")?;
    let encoded = stage4500_read_env_path("NSRP_STAGE4720_NCZ_INPUT")?;
    let prod = stage4500_read_env_path("NSRP_STAGE4280_KEYS")?;
    let root = stage4500_read_env_path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing previous QA workspace");
    fs::create_dir_all(&root)?;
    let raw_guard = crate::atomic_file::open_stable_input(&input)?;
    let raw_stamp = crate::atomic_file::SourceStamp::capture(&raw_guard)?;
    let enc_guard = crate::atomic_file::open_stable_input(&encoded)?;
    let enc_stamp = crate::atomic_file::SourceStamp::capture(&enc_guard)?;
    ensure!(
        raw_stamp.length > 10 * (1u64 << 30),
        "Need maximum raw sample"
    );
    let sentinel = b"prior verified output (QA only)";
    let output = root.join("cancel.nsz");
    fs::write(&output, sentinel)?;
    for block_mode in [true, false] {
        let cancel = AtomicBool::new(false);
        let mut keys = KeySet::load_with_local_title_keys(&prod)?;
        let mut requested = None;
        let mut reached = 0.0f32;
        let result = compress_nsp(
            &input,
            &output,
            &mut keys,
            &CompressOptions {
                level: 22,
                threads: 16,
                block_mode,
                long_mode: false,
            },
            &cancel,
            &mut |p| {
                reached = reached.max(p);
                if p >= 0.005 && requested.is_none() {
                    requested = Some(std::time::Instant::now());
                    cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            },
            &mut |_| {},
        );
        let wait = requested
            .context("Cancellation callback was not reached")?
            .elapsed();
        assert!(result.is_err());
        assert_eq!(fs::read(&output)?, sentinel);
        assert_eq!(fs::read_dir(&root)?.count(), 1, "Temporary output leaked");
        println!(
            "STAGE4720_CANCEL mode={} level=22 progress={reached:.6} return_ms={} prior_output=true",
            if block_mode { "block" } else { "stream" },
            wait.as_millis()
        );
    }
    fs::remove_file(&output)?;
    let output = root.join("cancel.nsp");
    fs::write(&output, sentinel)?;
    let cancel = AtomicBool::new(false);
    let mut requested = None;
    let mut reached = 0.0f32;
    let result = decompress_nsz_repaired(
        &encoded,
        &output,
        &root.join("missing-helper"),
        &prod,
        &cancel,
        &mut |p| {
            reached = reached.max(p);
            if p >= 0.02 && requested.is_none() {
                requested = Some(std::time::Instant::now());
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        },
        &mut |_| {},
    );
    let wait = requested
        .context("Decode cancellation callback was not reached")?
        .elapsed();
    assert!(result.is_err());
    assert_eq!(fs::read(&output)?, sentinel);
    assert_eq!(
        fs::read_dir(&root)?.count(),
        1,
        "Temporary decode output leaked"
    );
    println!(
        "STAGE4720_CANCEL mode=decode progress={reached:.6} return_ms={} prior_output=true",
        wait.as_millis()
    );
    crate::atomic_file::check_stable_input(&input, &raw_guard, &raw_stamp)?;
    crate::atomic_file::check_stable_input(&encoded, &enc_guard, &enc_stamp)?;
    Ok(())
}

#[test]
#[ignore = "maximum-size user-authorized NSP; requires isolated QA volume and keys"]
fn stage4470_real_max_nsp_nsz_roundtrip() -> Result<()> {
    use crate::ops::compress::{CompressOptions, compress_nsp, decompress_nsz_repaired};
    let path = |key: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os(key).context("Missing isolated QA argument")?,
        ))
    };
    let input = path("NSRP_STAGE4280_INPUT")?;
    let prod = path("NSRP_STAGE4280_KEYS")?;
    let root = path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(
        !root.exists(),
        "Refusing to overwrite previous QA workspace"
    );
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(
        stamp.length > 10 * (1u64 << 30),
        "Maximum real input must exceed 10 GiB"
    );
    fs::create_dir_all(&root)?;
    let cancel = AtomicBool::new(false);
    let expected = large_member_snapshot(std::slice::from_ref(&input), false)?;
    let largest = expected
        .iter()
        .filter(|(name, _)| name.ends_with(".nca"))
        .max_by_key(|(_, (size, _))| *size)
        .context("Missing raw NCA")?;
    ensure!(
        largest.1.0 > 4 * (1u64 << 30),
        "Largest NCA must exceed 4 GiB"
    );
    println!(
        "MAX_ROUNDTRIP input_bytes={} members={} largest_nca_bytes={}",
        stamp.length,
        expected.len(),
        largest.1.0
    );
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let level = std::env::var("NSRP_STAGE4470_LEVEL")
        .ok()
        .map(|s| s.parse::<i32>())
        .transpose()?
        .unwrap_or(1);
    ensure!((1..=22).contains(&level), "Invalid QA compression level");
    let threads = std::env::var("NSRP_STAGE4470_THREADS")
        .ok()
        .map(|s| s.parse::<usize>())
        .transpose()?
        .unwrap_or(4);
    let modes: &[bool] = if std::env::var_os("NSRP_STAGE4470_BOTH_MODES").is_some() {
        &[true, false]
    } else {
        &[true]
    };
    println!("MAX_QA_OPTIONS level={level} requested_threads={threads}");
    for &block_mode in modes {
        let label = if block_mode { "block" } else { "stream" };
        let nsz = root.join(format!("max_{label}.nsz"));
        let nsp = root.join(format!("max_{label}.nsp"));
        let options = CompressOptions {
            level,
            threads,
            block_mode,
            long_mode: false,
        };
        let mut last = 0;
        let mut log = |line: String| println!("MAX_WORKFLOW {line}");
        let start = std::time::Instant::now();
        let stats = compress_nsp(
            &input,
            &nsz,
            &mut keys,
            &options,
            &cancel,
            &mut |p| {
                let progress = (p.clamp(0.0, 1.0) * 100.0) as u32;
                if progress >= last + 10 {
                    last = progress;
                    println!("MAX_PROGRESS encode {label} {progress}%");
                }
            },
            &mut log,
        )?;
        let encoded_ms = start.elapsed().as_millis();
        let encoded_name = format!("{}.ncz", largest.0.trim_end_matches(".nca"));
        let entries = crate::ops::container::list_entries(&nsz, true)?;
        let encoded = entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(&encoded_name))
            .context("Largest real NCA was NOT compressed")?;
        ensure!(
            stats.ncz_count > 0 && encoded.size > 0,
            "No actual largest-member encoding"
        );
        println!(
            "MAX_ENCODE mode={label} bytes={} largest_encoded_bytes={} ncz={} ms={encoded_ms}",
            stats.output_size, encoded.size, stats.ncz_count
        );
        let start = std::time::Instant::now();
        last = 0;
        decompress_nsz_repaired(
            &nsz,
            &nsp,
            &root.join("nonexistent-helper"),
            &prod,
            &cancel,
            &mut |p| {
                let progress = (p.clamp(0.0, 1.0) * 100.0) as u32;
                if progress >= last + 10 {
                    last = progress;
                    println!("MAX_PROGRESS decode {label} {progress}%");
                }
            },
            &mut log,
        )?;
        let decoded_ms = start.elapsed().as_millis();
        assert_eq!(
            expected,
            large_member_snapshot(std::slice::from_ref(&nsp), false)?,
            "Complete PFS0 member map differs from original"
        );
        println!(
            "STAGE4470_MAX_ROUNDTRIP mode={label} input_bytes={} compressed_bytes={} restored_bytes={} members={} largest_nca_bytes={} encode_ms={encoded_ms} decode_ms={decoded_ms} exact=true",
            stamp.length,
            stats.output_size,
            fs::metadata(&nsp)?.len(),
            expected.len(),
            largest.1.0
        );
        fs::remove_file(nsz)?;
        fs::remove_file(nsp)?;
    }
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    Ok(())
}

#[test]
#[ignore = "large user-authorized ROM; dedicated empty same-volume QA workspace required"]
fn stage4280_real_large_container_roundtrip() -> Result<()> {
    use crate::ops::{
        compress::CompressOptions,
        convert::{ConvertOptions, TargetFormat, convert},
    };
    let path = |key: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os(key).context("Missing isolated QA argument")?,
        ))
    };
    let input = path("NSRP_STAGE4280_INPUT")?;
    let prod = path("NSRP_STAGE4280_KEYS")?;
    let root = path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing to overwrite prior QA workspace");
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(stamp.length > (4u64 << 30), "Real >4 GiB ROM required");
    fs::create_dir_all(&root)?;
    let resources = root.join("no-helpers");
    fs::create_dir(&resources)?;
    let cancel = AtomicBool::new(false);
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let compress = CompressOptions {
        level: 1,
        threads: 4,
        block_mode: true,
        long_mode: false,
    };
    let mut log = |line: String| println!("LARGE_WORKFLOW {line}");
    let mut run = |source: &Path, dir: &str, target, compress_after| -> Result<PathBuf> {
        let started = std::time::Instant::now();
        let mut last = 0u32;
        let output = convert(
            source,
            &root.join(dir),
            &resources,
            &prod,
            &mut keys,
            &ConvertOptions {
                target,
                compress_after,
                compression: compress.clone(),
            },
            &cancel,
            &mut |p| {
                let percent = (p.clamp(0.0, 1.0) * 100.0) as u32;
                if percent >= last + 20 {
                    last = percent;
                    println!("LARGE_PROGRESS {dir} {percent}%");
                }
            },
            &mut log,
        )?;
        println!(
            "LARGE_CONVERT step={dir} bytes={} ms={}",
            fs::metadata(&output)?.len(),
            started.elapsed().as_millis()
        );
        Ok(output)
    };
    let nsp = run(&input, "nsp", TargetFormat::Nsp, false)?;
    let expected = large_nca_snapshot(std::slice::from_ref(&nsp))?;
    let raw_bytes: u64 = expected.values().map(|(size, _)| size).sum();
    ensure!(
        raw_bytes > (4u64 << 30),
        "Restored payload must exceed 4 GiB"
    );
    let xci = run(&input, "xci", TargetFormat::Xci, false)?;
    assert_eq!(expected, large_nca_snapshot(std::slice::from_ref(&xci))?);
    println!(
        "LARGE_XCI_EXACT members={} raw_bytes={raw_bytes}",
        expected.len()
    );
    if std::env::var_os("NSRP_STAGE4280_XCZ").is_some() {
        let xcz = run(&xci, "xcz", TargetFormat::Xci, true)?;
        let count = crate::ops::container::list_entries(&xcz, true)?
            .iter()
            .filter(|e| e.name.to_ascii_lowercase().ends_with(".ncz"))
            .count();
        ensure!(count > 0, "XCZ test did not encode any NCZ member");
        fs::remove_file(&xci)?;
        let restored = run(&xcz, "restored-xci", TargetFormat::Xci, false)?;
        assert_eq!(
            expected,
            large_nca_snapshot(std::slice::from_ref(&restored))?
        );
        fs::remove_file(restored)?;
        let back = run(&xcz, "xcz-to-nsp", TargetFormat::Nsp, false)?;
        assert_eq!(expected, large_nca_snapshot(std::slice::from_ref(&back))?);
        fs::remove_file(back)?;
        fs::remove_file(xcz)?;
        println!("LARGE_XCZ_EXACT ncz={count} members={}", expected.len());
    } else {
        let back = run(&xci, "xci-to-nsp", TargetFormat::Nsp, false)?;
        assert_eq!(expected, large_nca_snapshot(std::slice::from_ref(&back))?);
        fs::remove_file(back)?;
        fs::remove_file(xci)?;
    }
    if nsp != input {
        fs::remove_file(nsp)?;
    }
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    println!(
        "STAGE4280_LARGE_ROUNDTRIP input_bytes={} raw_bytes={raw_bytes} members={} exact=true",
        stamp.length,
        expected.len()
    );
    Ok(())
}

#[test]
#[ignore = "large user-authorized ROM split/merge; dedicated empty QA workspace required"]
fn stage4285_real_large_split_merge() -> Result<()> {
    use crate::ops::{
        compress::CompressOptions,
        merge::{MergeFormat, MergeOptions, merge_packages},
        split::split_package,
    };
    let path = |key: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os(key).context("Missing isolated QA argument")?,
        ))
    };
    let input = path("NSRP_STAGE4280_INPUT")?;
    let prod = path("NSRP_STAGE4280_KEYS")?;
    let root = path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing to overwrite prior QA workspace");
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(stamp.length > (4u64 << 30), "Real >4 GiB ROM required");
    fs::create_dir_all(&root)?;
    let resources = root.join("no-helpers");
    fs::create_dir(&resources)?;
    let helper = resources.join("nonexistent");
    let cancel = AtomicBool::new(false);
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let mut log = |line: String| println!("LARGE_SPLIT_MERGE {line}");
    let started = std::time::Instant::now();
    let split = split_package(
        &input,
        &root.join("split"),
        &helper,
        &prod,
        false,
        &cancel,
        &mut |_| {},
        &mut log,
    )?;
    ensure!(split.len() >= 2, "No base/update or DLC split pair");
    let before = large_nca_snapshot(&split)?;
    let raw_bytes: u64 = before.values().map(|(size, _)| size).sum();
    ensure!(
        raw_bytes > (4u64 << 30),
        "Split payload did not exceed 4 GiB"
    );
    println!(
        "LARGE_SPLIT count={} raw_bytes={raw_bytes} ms={}",
        split.len(),
        started.elapsed().as_millis()
    );
    let started = std::time::Instant::now();
    let outputs = merge_packages(
        &split,
        &root.join("merged"),
        true,
        &resources,
        &helper,
        &prod,
        &mut keys,
        &MergeOptions {
            output_format: MergeFormat::Nsp,
            compress_after: false,
            use_game_title: false,
            decompression_threads: 4,
            compression: CompressOptions {
                level: 1,
                threads: 4,
                block_mode: true,
                long_mode: false,
            },
        },
        &cancel,
        &mut |_| {},
        &mut log,
    )?;
    let after = large_nca_snapshot(&outputs)?;
    assert_eq!(
        before, after,
        "Merged NCA members differ from split members"
    );
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    println!(
        "STAGE4285_LARGE_SPLIT_MERGE input_bytes={} split={} merged={} raw_bytes={raw_bytes} members={} ms={} exact=true",
        stamp.length,
        split.len(),
        outputs.len(),
        after.len(),
        started.elapsed().as_millis()
    );
    Ok(())
}

#[test]
#[ignore = "requires authorized real multi-GiB ticketed raw NSP, keys and isolated QA output"]
fn stage11057_real_multi_input_ticketed_compressed_merge() -> Result<()> {
    use crate::ops::{
        compress::{CompressOptions, compress_nsp},
        merge::{MergeFormat, MergeOptions, merge_packages},
        split::split_package,
    };
    let path = |key: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os(key).context("Missing isolated QA argument")?,
        ))
    };
    let input = path("NSRP_STAGE4280_INPUT")?;
    let prod = path("NSRP_STAGE4280_KEYS")?;
    let root = path("NSRP_STAGE4280_OUTPUT")?;
    ensure!(!root.exists(), "Refusing to overwrite prior QA workspace");
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(stamp.length > (4u64 << 30), "Real >4 GiB ROM required");
    fs::create_dir_all(&root)?;
    let resources = root.join("no-helpers");
    fs::create_dir(&resources)?;
    let helper = resources.join("nonexistent");
    let cancel = AtomicBool::new(false);
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let compression = CompressOptions {
        level: 1,
        threads: 4,
        block_mode: true,
        long_mode: true,
    };
    let options = MergeOptions {
        output_format: MergeFormat::Nsp,
        compress_after: false,
        use_game_title: false,
        decompression_threads: 2,
        compression: compression.clone(),
    };
    let split = split_package(
        &input,
        &root.join("split"),
        &helper,
        &prod,
        false,
        &cancel,
        &mut |_| {},
        &mut |line| println!("STAGE11057_SPLIT {line}"),
    )?;
    ensure!(
        split.len() >= 2,
        "Need independent base/update or DLC packages"
    );
    let baseline_start = std::time::Instant::now();
    let baseline = merge_packages(
        &split,
        &root.join("baseline"),
        true,
        &resources,
        &helper,
        &prod,
        &mut keys,
        &options,
        &cancel,
        &mut |_| {},
        &mut |_| {},
    )?;
    let baseline_ms = baseline_start.elapsed().as_millis();
    ensure!(baseline.len() == 1, "Expected one baseline merge group");
    let expected = large_member_snapshot(&baseline, false)?;
    assert_eq!(large_nca_snapshot(&split)?, large_nca_snapshot(&baseline)?);
    let compressed_dir = root.join("compressed");
    fs::create_dir(&compressed_dir)?;
    let mut compressed = Vec::new();
    let mut ticketed = Vec::new();
    for source in &split {
        let mut output = compressed_dir.join(source.file_name().context("Missing split filename")?);
        output.set_extension("nsz");
        let stats = compress_nsp(
            source,
            &output,
            &mut keys,
            &compression,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        let entries = crate::ops::container::list_entries(&output, false)?;
        if stats.ncz_count > 0
            && entries
                .iter()
                .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".tik"))
        {
            ticketed.push(output.clone());
        }
        println!(
            "STAGE11057_COMPRESS raw_bytes={} encoded_bytes={} ncz={}",
            stats.input_size, stats.output_size, stats.ncz_count
        );
        compressed.push(output);
    }
    ensure!(
        !ticketed.is_empty(),
        "No ticket-bearing compressed input was produced"
    );
    let compressed_guards = compressed
        .iter()
        .map(|p| -> Result<_> {
            let file = crate::atomic_file::open_stable_input(p)?;
            let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
            Ok((p.clone(), file, stamp))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut inputs = compressed.clone();
    inputs.push(compressed[0].clone()); // duplicate literal path: do not stage/decode twice
    let mut logs = Vec::new();
    let start = std::time::Instant::now();
    let mut fresh_keys = KeySet::load_with_local_title_keys(&prod)?;
    let merged = merge_packages(
        &inputs,
        &root.join("compressed-merged"),
        true,
        &resources,
        &helper,
        &prod,
        &mut fresh_keys,
        &options,
        &cancel,
        &mut |_| {},
        &mut |line| {
            println!("STAGE11057_MERGE {line}");
            logs.push(line);
        },
    )?;
    let merge_ms = start.elapsed().as_millis();
    ensure!(merged.len() == 1, "Expected one compressed merge group");
    assert_eq!(large_member_snapshot(&merged, false)?, expected);
    let digest = |p: &Path| -> Result<([u8; 32], u64)> {
        let mut hash = Sha256::new();
        let size = std::io::copy(&mut File::open(p)?, &mut hash)?;
        Ok((hash.finalize().into(), size))
    };
    assert_eq!(digest(&merged[0])?, digest(&baseline[0])?);
    let direct = ticketed
        .iter()
        .filter(|p| {
            logs.iter().any(|line| {
                line.starts_with("Verified NSZ:") && line.ends_with(&p.display().to_string())
            })
        })
        .count();
    // A split can legitimately separate a large ticketless Base from a
    // small, predominantly compressed ticket-bearing Update. Neither may
    // meet the normal-space direct policy. Correct fallback is a pass;
    // do not weaken the production budget to satisfy a fixture assumption.
    assert_eq!(
        logs.iter()
            .filter(|line| line.starts_with("Verified NSZ:") || line.contains("prepared_"))
            .count(),
        compressed.len(),
        "Repeated literal input must not create a second preparation job"
    );
    for (p, file, stamp) in &compressed_guards {
        crate::atomic_file::check_stable_input(p, file, stamp)?;
    }
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    println!(
        "STAGE11057_MULTI_INPUT packages={} supplied={} ticketed={} direct_ticketed={} merged_members={} baseline_ms={baseline_ms} compressed_merge_ms={merge_ms} exact=true",
        compressed.len(),
        inputs.len(),
        ticketed.len(),
        direct,
        expected.len()
    );
    Ok(())
}

/// Reuse the previous isolated split/baseline outputs as read-only test
/// fixtures. A complete ticketed package overlaps a separate Update. The
/// first input wins the equal-version Update selection, and the integrated
/// direct input supplies the Base, exercising real mixed-route publication.
#[test]
#[ignore = "requires authorized original and Stage11057 isolated QA outputs"]
fn stage11058_real_ticketed_overlap_direct_merge() -> Result<()> {
    use crate::ops::{
        compress::{CompressOptions, compress_nsp},
        merge::{MergeFormat, MergeOptions, merge_packages},
    };
    let path = |key: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os(key).context("Missing isolated QA argument")?,
        ))
    };
    let input = path("NSRP_STAGE4280_INPUT")?;
    let prod = path("NSRP_STAGE4280_KEYS")?;
    let root = path("NSRP_STAGE4280_OUTPUT")?;
    let prepared = path("NSRP_STAGE11058_PREPARED")?;
    ensure!(!root.exists(), "Refusing to overwrite prior QA workspace");
    let list = |dir: &str, extension: &str| -> Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(prepared.join(dir))? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry
                    .path()
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(extension))
            {
                paths.push(entry.path());
            }
        }
        paths.sort();
        Ok(paths)
    };
    let baseline = list("baseline", "nsp")?;
    let previous = list("compressed-merged", "nsp")?;
    let compressed = list("compressed", "nsz")?;
    ensure!(
        baseline.len() == 1 && previous.len() == 1 && compressed.len() >= 2,
        "Stage11057 fixtures incomplete"
    );
    let digest = |p: &Path| -> Result<([u8; 32], u64)> {
        let mut hash = Sha256::new();
        let size = std::io::copy(&mut File::open(p)?, &mut hash)?;
        Ok((hash.finalize().into(), size))
    };
    let reference = digest(&baseline[0])?;
    assert_eq!(digest(&previous[0])?, reference);
    println!(
        "STAGE11058_SPLIT_RECHECK bytes={} whole_hash_exact=true",
        reference.1
    );
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    ensure!(stamp.length > (4u64 << 30));
    fs::create_dir_all(&root)?;
    let cancel = AtomicBool::new(false);
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let compression = CompressOptions {
        level: 1,
        threads: 4,
        block_mode: true,
        long_mode: true,
    };
    let mut selected = None;
    for p in &compressed {
        let entries = crate::ops::container::list_entries(p, false)?;
        if entries
            .iter()
            .any(|e| crate::formats::name::ends_with_ascii_case(&e.name, ".tik"))
            && entries
                .iter()
                .any(|e| crate::formats::name::ends_with_ascii_case(&e.name, ".ncz"))
        {
            selected = Some(p.clone());
            break;
        }
    }
    let selected = selected.context("No independent ticketed compressed package")?;
    let full = root.join("full-ticketed.nsz");
    let stats = compress_nsp(
        &input,
        &full,
        &mut keys,
        &compression,
        &cancel,
        &mut |_| {},
        &mut |_| {},
    )?;
    ensure!(stats.ncz_count > 0);
    ensure!(
        crate::ops::container::list_entries(&full, false)?
            .iter()
            .any(|e| crate::formats::name::ends_with_ascii_case(&e.name, ".tik"))
    );
    println!(
        "STAGE11058_FULL_COMPRESS input_bytes={} encoded_bytes={} ncz={}",
        stats.input_size, stats.output_size, stats.ncz_count
    );
    let mut fresh_keys = KeySet::load_with_local_title_keys(&prod)?;
    let resources = root.join("no-helpers");
    fs::create_dir(&resources)?;
    let inputs = [selected.clone(), full.clone(), selected];
    let mut logs = Vec::new();
    let start = std::time::Instant::now();
    let merged = merge_packages(
        &inputs,
        &root.join("merged"),
        true,
        &resources,
        &resources.join("nonexistent"),
        &prod,
        &mut fresh_keys,
        &MergeOptions {
            output_format: MergeFormat::Nsp,
            compress_after: false,
            use_game_title: false,
            decompression_threads: 2,
            compression,
        },
        &cancel,
        &mut |_| {},
        &mut |line| {
            println!("STAGE11058_MERGE {line}");
            logs.push(line);
        },
    )?;
    let elapsed = start.elapsed().as_millis();
    ensure!(merged.len() == 1, "Expected one overlap merge group");
    assert_eq!(digest(&merged[0])?, reference);
    assert_eq!(
        logs.iter()
            .filter(|line| line.starts_with("Verified NSZ:")
                && line.ends_with(&full.display().to_string()))
            .count(),
        1,
        "Integrated ticketed input must qualify for the direct route"
    );
    assert_eq!(
        logs.iter()
            .filter(|line| line.starts_with("Verified NSZ:") || line.contains("prepared_"))
            .count(),
        2
    );
    crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    println!(
        "STAGE11058_OVERLAP unique_inputs=2 supplied=3 full_direct=true merged_bytes={} elapsed_ms={elapsed} whole_hash_exact=true",
        reference.1
    );
    Ok(())
}

#[test]
#[ignore = "real authorized raw NCA encode benchmark; isolated keys and temporary output"]
fn stage4256_real_ncz_encode_digest_abba() -> Result<()> {
    use crate::formats::ncz_stream::write_nca_region_to_ncz_unhashed;
    let input = PathBuf::from(std::env::var_os("NSRP_STAGE4280_INPUT").context("No real sample")?);
    let prod =
        PathBuf::from(std::env::var_os("NSRP_STAGE4280_KEYS").context("No isolated key path")?);
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    keys.add_ticket_keys_from_nsp(&input)?;
    let guard = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
    let mut reader = std::io::BufReader::with_capacity(2 * 1024 * 1024, guard);
    let index = crate::formats::pfs0::Pfs0Index::parse_reader(&mut reader, 0, stamp.length)?;
    let mut eligible = index
        .entries
        .iter()
        .filter(|e| {
            e.name.to_ascii_lowercase().ends_with(".nca")
                && e.size >= 8 * 1024 * 1024
                && e.size <= 1024 * 1024 * 1024
        })
        .collect::<Vec<_>>();
    eligible.sort_by_key(|e| e.size.abs_diff(256 * 1024 * 1024));
    let mut selected = None;
    for entry in eligible {
        let base = index.data_start + entry.offset;
        reader.seek(std::io::SeekFrom::Start(base))?;
        let mut header = vec![0; NCZ_HEADER_SIZE];
        reader.read_exact(&mut header)?;
        if let Ok(plan) = make_ncz_plan_from_reader(&mut reader, base, entry.size, &header, &keys) {
            selected = Some((base, entry.size, plan));
            break;
        }
    }
    let (base, size, plan) = selected.context("No suitable real 8 MiB..1 GiB compressible NCA")?;
    let cancel = AtomicBool::new(false);
    for block in [true, false] {
        let mut reference = None;
        for (round, hashed) in [true, false, false, true].into_iter().enumerate() {
            let mut out = tempfile::tempfile()?;
            let started = std::time::Instant::now();
            if hashed {
                write_nca_region_to_ncz(
                    &mut reader,
                    base,
                    size,
                    &plan,
                    &mut out,
                    1,
                    4,
                    block,
                    false,
                    &cancel,
                    |_, _| {},
                )?;
            } else {
                write_nca_region_to_ncz_unhashed(
                    &mut reader,
                    base,
                    size,
                    &plan,
                    &mut out,
                    1,
                    4,
                    block,
                    false,
                    &cancel,
                    |_, _| {},
                )?;
            }
            let elapsed = started.elapsed();
            let bytes = out.metadata()?.len();
            out.seek(std::io::SeekFrom::Start(0))?;
            let mut hash = Sha256::new();
            assert_eq!(std::io::copy(&mut out, &mut hash)?, bytes);
            let digest: [u8; 32] = hash.finalize().into();
            let pair = (bytes, digest);
            if let Some(old) = reference {
                assert_eq!(old, pair);
            } else {
                reference = Some(pair);
            }
            println!(
                "NCZ_ENCODE_ABBA block={block} round={} hashed={hashed} input_bytes={size} output_bytes={bytes} us={} exact=true",
                round + 1,
                elapsed.as_micros()
            );
        }
    }
    crate::atomic_file::check_stable_input(&input, reader.get_ref(), &stamp)?;
    Ok(())
}

#[test]
#[ignore = "requires user-authorized real ROM samples and isolated local keys"]
fn stage4248_real_control_same_size_edit_matrix() -> Result<()> {
    use crate::formats::nca::decrypt_header;
    use crate::ops::native_repack::repack_control_same_size;
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_SAMPLE_ROOT").context("Missing sample root")?);
    let prod = PathBuf::from(
        std::env::var_os("NSRP_STAGE89_PROD_KEYS").context("Missing local key path")?,
    );
    let keys = KeySet::load_with_local_title_keys(&prod)?;
    let cancel = AtomicBool::new(false);
    let mut count = 0usize;
    let mut unsupported = 0usize;
    let mut bytes = 0u64;
    let mut edit_time = std::time::Duration::ZERO;
    let snapshot = |root: &Path| -> Result<std::collections::BTreeMap<PathBuf, [u8; 32]>> {
        let mut result = std::collections::BTreeMap::new();
        for item in walkdir::WalkDir::new(root).follow_links(false) {
            let item = item?;
            if item.file_type().is_file() {
                result.insert(
                    item.path().strip_prefix(root)?.to_path_buf(),
                    Sha256::digest(fs::read(item.path())?).into(),
                );
            }
        }
        Ok(result)
    };
    for item in walkdir::WalkDir::new(&root).follow_links(false) {
        let item = item?;
        if !item.file_type().is_file()
            || !item
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| {
                    matches!(
                        e.to_ascii_lowercase().as_str(),
                        "nsp" | "nsz" | "xci" | "xcz"
                    )
                })
        {
            continue;
        }
        let path = item.path();
        let guard = crate::atomic_file::open_stable_input(path)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
        let entries = crate::ops::container::list_entries(path, true)?;
        let infos = entries
            .iter()
            .filter(|e| is_cnmt_container_entry(&e.name))
            .map(|e| read_cnmt_from_container_entry(path, e, &keys, &cancel))
            .collect::<Result<Vec<_>>>()?;
        let expected = crate::ops::ncz_integrity::expected_ncas(&infos)?;
        let mut seen = std::collections::HashSet::new();
        for info in &infos {
            let Some(name) = info.control_nca_name() else {
                continue;
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            let entry =
                resolve_content_entry(&entries, &name).context("Missing sample Control NCA")?;
            let temp = tempfile::tempdir()?;
            let source = temp.path().join("source.nca");
            let output = temp.path().join("output.nca");
            let extracted = temp.path().join("extracted");
            let verified = temp.path().join("verified");
            crate::ops::ncz_integrity::materialize_entry_verified(
                path,
                entry,
                &source,
                expected.get(&name.to_ascii_lowercase()),
                Some(&keys),
                &cancel,
            )?;
            let length = fs::metadata(&source)?.len();
            if !(NCA_XTS_HEADER_SIZE as u64..=crate::ops::native_repack::MAX_CONTROL_NCA)
                .contains(&length)
            {
                unsupported += 1;
                continue;
            }
            let mut header = vec![0; NCA_XTS_HEADER_SIZE];
            fs::File::open(&source)?.read_exact(&mut header)?;
            let nca = decrypt_header(&header, &keys)?;
            if nca.content_type != 2
                || nca.sections.len() != 1
                || nca.sections[0].encryption_type != 3
            {
                unsupported += 1;
                continue;
            }
            let at = 0x400 + nca.sections[0].index * 0x200;
            let h = &nca.decrypted_header[at..at + 0x200];
            if (h[2], h[3], h[4]) != (0, 3, 3)
                || &h[8..12] != b"IVFC"
                || h[5] != 0
                || h[0x100..0x140].iter().any(|&b| b != 0)
                || h[0x148..0x200].iter().any(|&b| b != 0)
            {
                unsupported += 1;
                continue;
            }
            let before = Sha256::digest(fs::read(&source)?);
            crate::ops::native_fs::unpack_nca_selected(
                &source, &extracted, &keys, &cancel, true, false,
            )?;
            let romfs = extracted.join("romfs");
            let nacp = romfs.join("control.nacp");
            let mut changed = fs::read(&nacp)?;
            ensure!(!changed.is_empty(), "Empty real NACP");
            changed[0] = if changed[0] == b'Q' { b'R' } else { b'Q' };
            fs::write(&nacp, changed)?;
            let want = snapshot(&romfs)?;
            let started = std::time::Instant::now();
            assert_eq!(
                repack_control_same_size(&source, &romfs, &output, &keys, &cancel)?,
                1
            );
            edit_time += started.elapsed();
            assert_eq!(length, fs::metadata(&output)?.len());
            crate::ops::native_fs::unpack_nca_selected(
                &output, &verified, &keys, &cancel, true, false,
            )?;
            assert_eq!(want, snapshot(&verified.join("romfs"))?);
            assert_eq!(before, Sha256::digest(fs::read(&source)?));
            count += 1;
            bytes += length;
        }
        crate::atomic_file::check_stable_input(path, &guard, &stamp)?;
    }
    ensure!(count > 0, "No supported real fixed-layout Control samples");
    println!(
        "STAGE4248_REAL_CONTROL edited={count} unsupported={unsupported} bytes={bytes} edit_ms={} exact=true",
        edit_time.as_millis()
    );
    Ok(())
}

#[test]
#[ignore = "requires user-authorized real sample, private key copies and isolated output"]
fn stage451_real_native_merge_compress_split_patch() -> Result<()> {
    use crate::ops::{
        compress::CompressOptions,
        merge::{MergeFormat, MergeOptions, merge_packages},
        native_fs::unpack_nca_region,
        patcher::{PatchOptions, patch_packages},
        split::split_package,
    };
    let env_path = |name: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os(name).context("Missing isolated QA argument")?,
        ))
    };
    let input = env_path("NSRP_STAGE451_INPUT")?;
    let prod = env_path("NSRP_STAGE451_KEYS")?;
    let root = env_path("NSRP_STAGE451_OUTPUT")?;
    ensure!(
        !root.exists(),
        "Refusing to overwrite an existing real QA run"
    );
    fs::create_dir_all(&root)?;
    let resources = root.join("no-external-tools");
    fs::create_dir(&resources)?;
    let helper = resources.join("hactoolnet.exe");
    fs::write(&helper, b"inert helper: all workflows must run natively")?;
    let source = crate::atomic_file::open_stable_input(&input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&source)?;
    let cancel = AtomicBool::new(false);
    let mut keys = KeySet::load_with_local_title_keys(&prod)?;
    let entries = crate::ops::container::list_entries(&input, true)?;
    let metas = entries
        .iter()
        .filter(|e| is_cnmt_container_entry(&e.name))
        .map(|e| read_cnmt_from_container_entry(&input, e, &keys, &cancel))
        .collect::<Result<Vec<_>>>()?;
    let identity = |infos: &[CnmtInfo]| {
        infos
            .iter()
            .map(|m| {
                (
                    m.title_id.clone(),
                    m.version,
                    m.cnmt_nca_name.to_ascii_lowercase(),
                )
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let meta_set = identity(&metas);
    let mut log = |line: String| {
        println!("WORKFLOW {line}");
    };
    let split = split_package(
        &input,
        &root.join("split"),
        &helper,
        &prod,
        false,
        &cancel,
        &mut |_| {},
        &mut log,
    )?;
    ensure!(split.len() >= 2, "No real base/update split pair");
    println!("STAGE451_SPLIT packages={}", split.len());
    let compression = CompressOptions {
        level: 3,
        threads: 4,
        block_mode: true,
        long_mode: false,
    };
    for (target, compressed, dir) in [
        (MergeFormat::Xci, false, "xci"),
        (MergeFormat::Nsp, true, "nsz"),
    ] {
        let output = merge_packages(
            &split,
            &root.join(dir),
            true,
            &resources,
            &helper,
            &prod,
            &mut keys,
            &MergeOptions {
                output_format: target,
                compress_after: compressed,
                use_game_title: false,
                decompression_threads: 4,
                compression: compression.clone(),
            },
            &cancel,
            &mut |_| {},
            &mut log,
        )?;
        ensure!(output.len() == 1, "Unexpected merge output count");
        let output = &output[0];
        let entries = crate::ops::container::list_entries(output, true)?;
        let infos = entries
            .iter()
            .filter(|e| is_cnmt_container_entry(&e.name))
            .map(|e| read_cnmt_from_container_entry(output, e, &keys, &cancel))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(identity(&infos), meta_set);
        let mut required = 0usize;
        for cnmt in &infos {
            for c in &cnmt.contents {
                let name = format!("{}.nca", c.nca_id);
                let Some(entry) = resolve_content_entry(&entries, &name) else {
                    ensure!(c.content_type == 6, "Required content missing after merge");
                    continue;
                };
                let raw_size = if entry.name.to_ascii_lowercase().ends_with(".ncz") {
                    crate::formats::ncz_stream::reconstructed_nca_size(
                        &mut File::open(output)?,
                        entry.offset,
                        entry.size,
                    )?
                } else {
                    entry.size
                };
                assert_eq!(raw_size, c.size);
                required += 1;
            }
        }
        let resplit = split_package(
            output,
            &root.join(format!("resplit-{dir}")),
            &helper,
            &prod,
            false,
            &cancel,
            &mut |_| {},
            &mut log,
        )?;
        assert_eq!(resplit.len(), split.len());
        // Compare every NCA and CNMT member from the first and second split.
        let members =
            |paths: &[PathBuf]| -> Result<std::collections::BTreeMap<String, (u64, [u8; 32])>> {
                let mut result = std::collections::BTreeMap::new();
                for p in paths {
                    let entries = crate::ops::container::list_entries(p, false)?;
                    for e in entries
                        .into_iter()
                        .filter(|e| e.name.to_ascii_lowercase().ends_with(".nca"))
                    {
                        let mut f = File::open(p)?;
                        f.seek(std::io::SeekFrom::Start(e.offset))?;
                        let mut digest = Sha256::new();
                        let n = std::io::copy(&mut f.take(e.size), &mut digest)?;
                        assert_eq!(n, e.size);
                        let item = (e.size, digest.finalize().into());
                        if let Some(old) = result.insert(e.name.to_ascii_lowercase(), item) {
                            assert_eq!(old, item);
                        }
                    }
                }
                Ok(result)
            };
        let before = members(&split)?;
        assert_eq!(members(&resplit)?, before);
        println!(
            "STAGE451_ROUNDTRIP format={dir} bytes={} cnmts={} required={} exact_nca_members={}",
            fs::metadata(output)?.len(),
            infos.len(),
            required,
            before.len()
        );
    }
    let patch = root.join("patch-input").join("romfs");
    fs::create_dir_all(&patch)?;
    let marker = b"NSRP isolated native patch verification\n";
    fs::write(patch.join("nsrp_qa_probe.txt"), marker)?;
    let patch_started = std::time::Instant::now();
    let patched = patch_packages(
        &split,
        &[patch.parent().unwrap().to_path_buf()],
        &root.join("patched"),
        &resources,
        &helper,
        &prod,
        &mut keys,
        &PatchOptions {
            compression,
            ..Default::default()
        },
        &cancel,
        &mut |_| {},
        &mut log,
    )?;
    let entries = crate::ops::container::list_entries(&patched, true)?;
    println!(
        "STAGE616_PATCH_LATENCY elapsed_ms={}",
        patch_started.elapsed().as_millis()
    );
    let infos = entries
        .iter()
        .filter(|e| is_cnmt_container_entry(&e.name))
        .map(|e| read_cnmt_from_container_entry(&patched, e, &keys, &cancel))
        .collect::<Result<Vec<_>>>()?;
    let updated = infos
        .iter()
        .find(|m| m.meta_type == ContentMetaType::Update)
        .context("Patched update metadata absent")?;
    let program = updated
        .contents
        .iter()
        .find(|c| c.content_type == 1)
        .context("Patched Program metadata absent")?;
    let entry = resolve_content_entry(&entries, &format!("{}.nca", program.nca_id))
        .context("Patched program entry absent")?;
    let mut f = File::open(&patched)?;
    f.seek(std::io::SeekFrom::Start(entry.offset))?;
    let mut digest = Sha256::new();
    assert_eq!(
        std::io::copy(&mut f.take(entry.size), &mut digest)?,
        program.size
    );
    assert_eq!(digest.finalize().as_slice(), &program.hash);
    let dest = root.join("patch-verify");
    let stats = unpack_nca_region(&patched, entry.offset, entry.size, &dest, &keys, &cancel)?;
    assert_eq!(fs::read(dest.join("romfs/nsrp_qa_probe.txt"))?, marker);
    assert_eq!(
        fs::read(helper)?,
        b"inert helper: all workflows must run natively"
    );
    crate::atomic_file::check_stable_input(&input, &source, &stamp)?;
    println!(
        "STAGE451_PATCH bytes={} romfs={} exefs={} program_hash_exact=true marker_exact=true",
        fs::metadata(&patched)?.len(),
        stats.romfs_files,
        stats.pfs0_files
    );
    Ok(())
}

#[test]
#[ignore = "requires authorized real package and isolated runtime keys"]
fn stage485_real_selected_program_pair() -> Result<()> {
    use crate::ops::{
        extract::{ExtractOptions, extract},
        native_fs::unpack_patched_nca,
        ncz_integrity::{expected_ncas, materialize_entry_verified},
    };
    let input =
        PathBuf::from(std::env::var_os("NSRP_STAGE451_INPUT").context("Missing real input")?);
    let prod =
        PathBuf::from(std::env::var_os("NSRP_STAGE451_KEYS").context("Missing isolated keys")?);
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE485_OUTPUT").context("Missing isolated output")?);
    ensure!(!root.exists(), "Refusing to overwrite prior QA");
    fs::create_dir_all(&root)?;
    let cancel = AtomicBool::new(false);
    let keys = KeySet::load_with_local_title_keys(&prod)?;
    let entries = crate::ops::container::list_entries(&input, true)?;
    let infos = entries
        .iter()
        .filter(|e| is_cnmt_container_entry(&e.name))
        .map(|e| read_cnmt_from_container_entry(&input, e, &keys, &cancel))
        .collect::<Result<Vec<_>>>()?;
    let base = infos
        .iter()
        .find(|m| m.meta_type == ContentMetaType::Base)
        .context("Missing base")?;
    let update = infos
        .iter()
        .find(|m| m.meta_type == ContentMetaType::Update)
        .context("Missing update")?;
    let program_name = |info: &CnmtInfo| -> Result<String> {
        Ok(format!(
            "{}.nca",
            info.contents
                .iter()
                .find(|c| c.content_type == 1)
                .context("Missing Program")?
                .nca_id
        ))
    };
    let patch_name = program_name(update)?;
    let base_name = program_name(base)?;
    let helper = root.join("hactoolnet.exe");
    fs::write(&helper, b"inert helper")?;
    let mut logs = Vec::new();
    let out = root.join("output");
    let outputs = extract(
        &input,
        &out,
        &root.join("workspace"),
        &helper,
        &prod,
        &ExtractOptions {
            selected_names: vec![patch_name.clone()],
            unpack_nca: true,
        },
        &cancel,
        &mut |_| {},
        &mut |line| {
            println!("PAIR_EXTRACT {line}");
            logs.push(line);
        },
    )?;
    assert_eq!(outputs, vec![out.join(&patch_name)]);
    assert!(outputs[0].is_dir());
    assert_eq!(fs::read_dir(&out)?.count(), 1);
    assert!(
        logs.iter()
            .any(|line| line.contains("Native paired Program BKTR extraction complete"))
    );
    let expected = expected_ncas(&infos)?;
    let base_file = root.join("base.nca");
    let patch_file = root.join("patch.nca");
    for (name, file) in [(&base_name, &base_file), (&patch_name, &patch_file)] {
        let entry = resolve_content_entry(&entries, name).context("Missing exact entry")?;
        materialize_entry_verified(
            &input,
            entry,
            file,
            expected.get(&name.to_ascii_lowercase()),
            Some(&keys),
            &cancel,
        )?;
    }
    let reference = root.join("direct-reference");
    let stats = unpack_patched_nca(
        &patch_file,
        &base_file,
        &reference,
        &keys,
        &cancel,
        true,
        true,
    )?;
    let tree_hashes = |path: &Path| -> Result<std::collections::BTreeMap<PathBuf, [u8; 32]>> {
        let mut hashes = std::collections::BTreeMap::new();
        for item in walkdir::WalkDir::new(path).follow_links(false) {
            let item = item?;
            if item.file_type().is_file() {
                let mut hash = Sha256::new();
                std::io::copy(&mut File::open(item.path())?, &mut hash)?;
                hashes.insert(
                    item.path().strip_prefix(path)?.to_path_buf(),
                    hash.finalize().into(),
                );
            }
        }
        Ok(hashes)
    };
    assert_eq!(tree_hashes(&outputs[0])?, tree_hashes(&reference)?);
    assert_eq!(fs::read(helper)?, b"inert helper");
    println!(
        "STAGE485_SELECTED_PAIR romfs={} exefs={} exact=true unselected_base_published=false",
        stats.romfs_files, stats.pfs0_files
    );
    Ok(())
}

#[test]
#[ignore = "requires user-authorized local package samples and their runtime keys"]
fn stage89_native_metadata_real_package_matrix() -> Result<()> {
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_SAMPLE_ROOT").context("Missing sample root")?);
    let prod = PathBuf::from(
        std::env::var_os("NSRP_STAGE89_PROD_KEYS").context("Missing runtime key path")?,
    );
    let keys = KeySet::load_with_local_title_keys(&prod)?;
    let cancel = AtomicBool::new(false);
    let mut checked = 0usize;
    let mut large = 0usize;
    let mut failures = Vec::new();
    for item in walkdir::WalkDir::new(&root).follow_links(false) {
        let item = item?;
        let path = item.path();
        if !item.file_type().is_file()
            || !path.extension().and_then(|s| s.to_str()).is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "nsp" | "nsz" | "xci" | "xcz"
                )
            })
        {
            continue;
        }
        let before = fs::metadata(path)?;
        let outcome = (|| -> Result<usize> {
            let entries = crate::ops::container::list_entries(path, true)?;
            let mut count = 0usize;
            for entry in entries
                .iter()
                .filter(|entry| is_cnmt_container_entry(&entry.name))
            {
                let info = read_cnmt_from_container_entry(path, entry, &keys, &cancel)?;
                ensure!(!info.contents.is_empty(), "Empty real CNMT content table");
                count += 1;
            }
            ensure!(count > 0, "No readable CNMT");
            Ok(count)
        })();
        let after = fs::metadata(path)?;
        assert_eq!(before.len(), after.len());
        assert_eq!(before.modified()?, after.modified()?);
        match outcome {
            Ok(count) => {
                checked += 1;
                large += usize::from(before.len() > (4u64 << 30));
                println!(
                    "STAGE89_NATIVE_METADATA_PASS bytes={} cnmt_count={count} file={}",
                    before.len(),
                    path.display()
                );
            }
            Err(error) => {
                failures.push(format!("{}: {error:#}", path.display()));
            }
        }
    }
    ensure!(checked > 0, "No authorized samples could be read");
    ensure!(
        failures.is_empty(),
        "Real sample metadata failures: {failures:?}"
    );
    println!("STAGE89_REAL_NATIVE_METADATA_SUMMARY samples={checked} over_4gib={large}");
    Ok(())
}

/// Read-only qualification of the user's project sample directory. Keys
/// remain local and no modified game image is produced. Only aggregate
/// counts are emitted; all temporary metadata/Control files are private.
#[test]
#[ignore = "requires user-authorized sample directory and local runtime keys"]
fn stage341_real_sample_native_metadata_control_and_edit_matrix() -> Result<()> {
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_SAMPLE_ROOT").context("Missing sample root")?);
    let prod = PathBuf::from(
        std::env::var_os("NSRP_STAGE89_PROD_KEYS").context("Missing local key path")?,
    );
    let keys = KeySet::load_with_local_title_keys(&prod)?;
    let cancel = AtomicBool::new(false);
    let mut packages = 0usize;
    let mut metadata = 0usize;
    let mut edits = 0usize;
    let mut controls = 0usize;
    let mut edit_unsupported = 0usize;
    let mut control_failures = 0usize;
    let mut metadata_failures = 0usize;
    for item in walkdir::WalkDir::new(&root).follow_links(false) {
        let item = item?;
        if !item.file_type().is_file()
            || !item
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| {
                    matches!(
                        e.to_ascii_lowercase().as_str(),
                        "nsp" | "nsz" | "xci" | "xcz"
                    )
                })
        {
            continue;
        }
        let path = item.path();
        let guard = crate::atomic_file::open_stable_input(path)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
        let entries = crate::ops::container::list_entries(path, true)?;
        let mut infos = Vec::new();
        for entry in entries.iter().filter(|e| is_cnmt_container_entry(&e.name)) {
            let info = match read_cnmt_from_container_entry(path, entry, &keys, &cancel) {
                Ok(info) => info,
                Err(_) => {
                    metadata_failures += 1;
                    continue;
                }
            };
            metadata += 1;
            let temp = tempfile::tempdir()?;
            let source = temp.path().join("meta.nca");
            let output = temp.path().join("same.nca");
            if extract_metadata_nca(path, entry, &source, &cancel).is_ok() {
                match crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                    &source, &info.raw, &info.raw, &output, &keys, &cancel,
                ) {
                    Ok(true) => {
                        assert_eq!(fs::read(source)?, fs::read(output)?);
                        edits += 1;
                    }
                    _ => edit_unsupported += 1,
                }
            } else {
                edit_unsupported += 1;
            }
            infos.push(info);
        }
        let expected = crate::ops::ncz_integrity::expected_ncas(&infos)?;
        let mut seen = std::collections::HashSet::new();
        for info in &infos {
            let Some(name) = info.control_nca_name() else {
                continue;
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            let Some(entry) = resolve_content_entry(&entries, &name) else {
                control_failures += 1;
                continue;
            };
            let temp = tempfile::tempdir()?;
            let control = temp.path().join("control.nca");
            let out = temp.path().join("control");
            let result = (|| -> Result<()> {
                ensure!(
                    entry.size <= 64 * 1024 * 1024,
                    "Control sample exceeds bounded test"
                );
                crate::ops::ncz_integrity::materialize_entry_verified(
                    path,
                    entry,
                    &control,
                    expected.get(&name.to_ascii_lowercase()),
                    Some(&keys),
                    &cancel,
                )?;
                ensure!(
                    fs::metadata(&control)?.len() <= 64 * 1024 * 1024,
                    "Control decoded sample exceeds bound"
                );
                let stats = crate::ops::native_fs::unpack_nca_selected(
                    &control, &out, &keys, &cancel, true, false,
                )?;
                ensure!(
                    stats.romfs_files > 0 && out.join("romfs/control.nacp").is_file(),
                    "Control output incomplete"
                );
                Ok(())
            })();
            if result.is_ok() {
                controls += 1;
            } else {
                control_failures += 1;
            }
        }
        crate::atomic_file::check_stable_input(path, &guard, &stamp)?;
        packages += 1;
    }
    ensure!(packages > 0 && metadata > 0, "No readable sample metadata");
    println!(
        "STAGE341_SAMPLE_MATRIX packages={packages} metadata={metadata} metadata_failures={metadata_failures} unchanged_edits={edits} edit_unsupported={edit_unsupported} control_ok={controls} control_failures={control_failures}"
    );
    Ok(())
}

#[test]
#[ignore = "authorized local sample header diagnostic; no output game"]
fn stage351_program_layout_inventory() -> Result<()> {
    use crate::formats::nca::decrypt_header;
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_SAMPLE_ROOT").context("Missing sample root")?);
    let prod =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_PROD_KEYS").context("Missing key path")?);
    let keys = KeySet::load_with_local_title_keys(&prod)?;
    let cancel = AtomicBool::new(false);
    let mut samples = Vec::new();
    for item in walkdir::WalkDir::new(root).follow_links(false) {
        let item = item?;
        if item.file_type().is_file()
            && item
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| {
                    matches!(
                        e.to_ascii_lowercase().as_str(),
                        "nsp" | "nsz" | "xci" | "xcz"
                    )
                })
        {
            samples.push((item.metadata()?.len(), item.path().to_path_buf()));
        }
    }
    samples.sort_by_key(|x| x.0);
    let mut programs = 0;
    for (sample_index, (bytes, path)) in samples.iter().enumerate() {
        let guard = crate::atomic_file::open_stable_input(path)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
        let entries = crate::ops::container::list_entries(path, true)?;
        let mut reader = File::open(path)?;
        for (idx, e) in entries
            .iter()
            .filter(|e| is_cnmt_container_entry(&e.name))
            .enumerate()
        {
            let info = read_cnmt_from_container_entry(path, e, &keys, &cancel)?;
            for (content_index, c) in info
                .contents
                .iter()
                .enumerate()
                .filter(|(_, c)| c.content_type == 1)
            {
                let name = format!("{}.nca", c.nca_id);
                let Some(entry) = resolve_content_entry(&entries, &name) else {
                    println!(
                        "PROGRAM_MISSING sample={sample_index} meta={idx} content={content_index}"
                    );
                    continue;
                };
                let mut header = [0u8; NCA_XTS_HEADER_SIZE];
                reader.seek(std::io::SeekFrom::Start(entry.offset))?;
                reader.read_exact(&mut header)?;
                let nca = decrypt_header(&header, &keys)?;
                programs += 1;
                println!(
                    "PROGRAM sample={sample_index} package_bytes={bytes} meta={idx} content={content_index} type={:?} size={} sections={} rights={}",
                    info.meta_type,
                    c.size,
                    nca.sections.len(),
                    nca.rights_id.iter().any(|&b| b != 0)
                );
                for sec in &nca.sections {
                    let fs =
                        &nca.decrypted_header[0x400 + sec.index * 0x200..0x600 + sec.index * 0x200];
                    println!(
                        "SECTION index={} fs={} hash={} crypt={} metadata_type={} indirect={} sparse={} compression={} metadata_hash={} other={} extent={}",
                        sec.index,
                        fs[2],
                        fs[3],
                        fs[4],
                        fs[5],
                        fs[0x100..0x140].iter().any(|&b| b != 0),
                        fs[0x148..0x178].iter().any(|&b| b != 0),
                        fs[0x178..0x1a0].iter().any(|&b| b != 0),
                        fs[0x1a0..0x1d0].iter().any(|&b| b != 0),
                        fs[0x1d0..].iter().any(|&b| b != 0),
                        sec.size
                    );
                    if fs[0x178..0x1a0].iter().any(|&b| b != 0) {
                        let levels = u32::from_le_bytes(fs[0x14..0x18].try_into()?);
                        if (2..=7).contains(&levels) {
                            let at = 0x18 + (levels as usize - 2) * 0x18;
                            let off = u64::from_le_bytes(fs[at..at + 8].try_into()?);
                            let len = u64::from_le_bytes(fs[at + 8..at + 16].try_into()?);
                            let table = u64::from_le_bytes(fs[0x178..0x180].try_into()?);
                            let table_size = u64::from_le_bytes(fs[0x180..0x188].try_into()?);
                            println!(
                                "COMPRESS_GEOMETRY level_offset={off} level_len={len} level_end={} table_offset={table} table_size={table_size} section_size={}",
                                off + len,
                                sec.size
                            );
                        }
                    }
                    if sec.encryption_type == 4 {
                        println!(
                            "PATCH_GEOMETRY reloc_offset={} reloc_size={} enc_offset={} enc_size={}",
                            u64::from_le_bytes(fs[0x100..0x108].try_into()?),
                            u64::from_le_bytes(fs[0x108..0x110].try_into()?),
                            u64::from_le_bytes(fs[0x120..0x128].try_into()?),
                            u64::from_le_bytes(fs[0x128..0x130].try_into()?)
                        );
                    }
                }
            }
        }
        crate::atomic_file::check_stable_input(path, &guard, &stamp)?;
    }
    ensure!(programs > 0, "No Programs found");
    println!(
        "STAGE351_INVENTORY samples={} programs={programs}",
        samples.len()
    );
    Ok(())
}

#[test]
#[ignore = "authorized local samples; native and independent LibHac pair comparison"]
fn stage362_real_paired_program_reference() -> Result<()> {
    use crate::ops::{
        native_fs::{unpack_nca_selected, unpack_patched_nca},
        ncz_integrity::{expected_ncas, materialize_entry_verified},
    };
    use std::{
        collections::BTreeMap,
        process::{Command, Stdio},
        time::Instant,
    };
    fn digest_tree(dir: &Path) -> Result<BTreeMap<PathBuf, [u8; 32]>> {
        let mut result = BTreeMap::new();
        ensure!(dir.is_dir(), "Missing extracted tree");
        for e in walkdir::WalkDir::new(dir).follow_links(false) {
            let e = e?;
            ensure!(!e.file_type().is_symlink(), "Unexpected reference symlink");
            if e.file_type().is_file() {
                let mut f = File::open(e.path())?;
                let mut digest = Sha256::new();
                std::io::copy(&mut f, &mut digest)?;
                result.insert(
                    e.path().strip_prefix(dir)?.to_path_buf(),
                    digest.finalize().into(),
                );
            }
        }
        ensure!(!result.is_empty(), "Empty extracted tree");
        Ok(result)
    }
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_SAMPLE_ROOT").context("Missing sample root")?);
    let prod = PathBuf::from(
        std::env::var_os("NSRP_STAGE89_PROD_KEYS").context("Missing runtime key path")?,
    );
    let helper = crate::process::test_reference_libhac()?;
    let cancel = AtomicBool::new(false);
    let mut samples = Vec::new();
    for item in walkdir::WalkDir::new(root).follow_links(false) {
        let item = item?;
        if item.file_type().is_file()
            && item
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("nsz"))
            && item.metadata()?.len() < 512 * 1024 * 1024
        {
            samples.push((item.metadata()?.len(), item.path().to_path_buf()));
        }
    }
    samples.sort_by_key(|x| x.0);
    // Smaller uncompressed base first, then compressed base + patch.
    samples.reverse();
    let mut pairs = 0;
    let mut matched = 0;
    let mut errors = 0;
    for (bytes, path) in samples {
        let guard = crate::atomic_file::open_stable_input(&path)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
        let entries = crate::ops::container::list_entries(&path, true)?;
        let keys = KeySet::load_with_local_title_keys(&prod)?;
        let infos = entries
            .iter()
            .filter(|e| is_cnmt_container_entry(&e.name))
            .map(|e| read_cnmt_from_container_entry(&path, e, &keys, &cancel))
            .collect::<Result<Vec<_>>>()?;
        let expected = expected_ncas(&infos)?;
        for base in infos
            .iter()
            .filter(|i| i.meta_type == ContentMetaType::Base)
        {
            let update = infos
                .iter()
                .filter(|i| {
                    i.meta_type == ContentMetaType::Update
                        && base_title_id(&i.title_id).ok() == base_title_id(&base.title_id).ok()
                })
                .max_by_key(|i| i.version);
            let Some(update) = update else {
                continue;
            };
            let Some(b) = base.contents.iter().find(|c| c.content_type == 1) else {
                continue;
            };
            let Some(u) = update.contents.iter().find(|c| c.content_type == 1) else {
                continue;
            };
            if b.size > 1024 * 1024 * 1024 || u.size > 512 * 1024 * 1024 {
                continue;
            }
            let temp = tempfile::tempdir()?;
            let base_path = temp.path().join("base.nca");
            let patch_path = temp.path().join("patch.nca");
            for (c, target) in [(b, &base_path), (u, &patch_path)] {
                let name = format!("{}.nca", c.nca_id);
                let e = resolve_content_entry(&entries, &name).context("Program entry absent")?;
                materialize_entry_verified(
                    &path,
                    e,
                    target,
                    expected.get(&name.to_ascii_lowercase()),
                    Some(&keys),
                    &cancel,
                )?;
            }
            pairs += 1;
            println!(
                "PAIR_START sample_bytes={bytes} base_bytes={} patch_bytes={}",
                b.size, u.size
            );
            let native_base = temp.path().join("base-native");
            let base_result =
                unpack_nca_selected(&base_path, &native_base, &keys, &cancel, true, true);
            match base_result {
                Ok(s) => println!(
                    "BASE_NATIVE sample_bytes={bytes} romfs={} pfs={}",
                    s.romfs_files, s.pfs0_files
                ),
                Err(e) => println!("BASE_NATIVE_FAILED sample_bytes={bytes} error={e:#}"),
            }
            let native = temp.path().join("native");
            let start = Instant::now();
            let result =
                unpack_patched_nca(&patch_path, &base_path, &native, &keys, &cancel, true, true);
            let native_ms = start.elapsed().as_millis();
            if let Err(e) = result {
                println!("PAIR_NATIVE_FAILED sample_bytes={bytes} error={e:#}");
                errors += 1;
                continue;
            }
            let reference = temp.path().join("reference");
            fs::create_dir_all(&reference)?;
            let profile = temp.path().join("profile");
            fs::create_dir_all(&profile)?;
            let start = Instant::now();
            let status = Command::new(&helper)
                .arg("-k")
                .arg(&prod)
                .arg("--disablekeywarns")
                .arg("--enablehash")
                .arg("-t")
                .arg("nca")
                .arg("--basenca")
                .arg(&base_path)
                .arg("--romfsdir")
                .arg(reference.join("romfs"))
                .arg("--exefsdir")
                .arg(reference.join("exefs"))
                .arg(&patch_path)
                .current_dir(temp.path())
                .env("HOME", &profile)
                .env("USERPROFILE", &profile)
                .env("APPDATA", &profile)
                .env("LOCALAPPDATA", &profile)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            let ref_ms = start.elapsed().as_millis();
            if !status.success() {
                println!("PAIR_REFERENCE_FAILED sample_bytes={bytes} status={status}");
                errors += 1;
                continue;
            }
            let a = digest_tree(&native.join("romfs"))?;
            let b = digest_tree(&reference.join("romfs"))?;
            let x = digest_tree(&native.join("exefs"))?;
            let y = digest_tree(&reference.join("exefs"))?;
            let exact = a == b && x == y;
            println!(
                "PAIR_COMPARE sample_bytes={bytes} romfs_native={} romfs_ref={} exefs_native={} exefs_ref={} exact={exact} native_ms={native_ms} libhac_ms={ref_ms}",
                a.len(),
                b.len(),
                x.len(),
                y.len()
            );
            if exact {
                matched += 1;
            } else {
                errors += 1;
            }
        }
        crate::atomic_file::check_stable_input(&path, &guard, &stamp)?;
    }
    println!("STAGE362_PAIR_MATRIX pairs={pairs} matched={matched} errors={errors}");
    ensure!(pairs > 0, "No bounded Base/Update pairs found");
    Ok(())
}

#[test]
#[ignore = "requires authorized local samples; outputs remain private and temporary"]
fn stage343_real_native_small_package_workflows() -> Result<()> {
    use crate::ops::{
        compress::CompressOptions,
        convert::{ConvertOptions, TargetFormat, convert},
    };
    let root =
        PathBuf::from(std::env::var_os("NSRP_STAGE89_SAMPLE_ROOT").context("Missing sample root")?);
    let prod = PathBuf::from(
        std::env::var_os("NSRP_STAGE89_PROD_KEYS").context("Missing local key path")?,
    );
    let mut candidates = Vec::new();
    for item in walkdir::WalkDir::new(root).follow_links(false) {
        let item = item?;
        if item.file_type().is_file()
            && item
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("nsz"))
        {
            let size = item.metadata()?.len();
            if size < 512 * 1024 * 1024 {
                candidates.push((size, item.path().to_path_buf()));
            }
        }
    }
    candidates.sort_by_key(|x| x.0);
    ensure!(!candidates.is_empty(), "No bounded real NSZ sample");
    let mut converted_nsp = 0;
    let mut converted_xci = 0;
    let mut splits = 0;
    let mut program_checked = 0;
    let mut program_failed = 0;
    let mut failures = 0;
    let cancel = AtomicBool::new(false);
    for (size, input) in candidates.into_iter().take(2) {
        let guard = crate::atomic_file::open_stable_input(&input)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&guard)?;
        let temp = tempfile::tempdir()?;
        let resources = temp.path().join("no-external-tools");
        fs::create_dir_all(&resources)?;
        let mut keys = KeySet::load_with_local_title_keys(&prod)?;
        let entries = crate::ops::container::list_entries(&input, true)?;
        let infos = entries
            .iter()
            .filter(|e| is_cnmt_container_entry(&e.name))
            .map(|e| read_cnmt_from_container_entry(&input, e, &keys, &cancel))
            .collect::<Result<Vec<_>>>()?;
        let expected_names = infos
            .iter()
            .map(|i| i.cnmt_nca_name.to_ascii_lowercase())
            .collect::<std::collections::HashSet<_>>();
        let mut decoded_sum = 0u64;
        let mut src = std::io::BufReader::new(File::open(&input)?);
        for e in &entries {
            let len = if e.name.to_ascii_lowercase().ends_with(".ncz") {
                crate::formats::ncz_stream::reconstructed_nca_size(&mut src, e.offset, e.size)?
            } else {
                e.size
            };
            decoded_sum = decoded_sum
                .checked_add(len)
                .context("Decoded sample size overflow")?;
        }
        if decoded_sum > 1024 * 1024 * 1024 {
            println!(
                "STAGE343_SAMPLE_SKIP bytes={size} decoded={decoded_sum} reason=bounded_space"
            );
            continue;
        }
        for target in [TargetFormat::Nsp, TargetFormat::Xci] {
            let out = temp.path().join(if target == TargetFormat::Nsp {
                "nsp"
            } else {
                "xci"
            });
            let result = convert(
                &input,
                &out,
                &resources,
                &prod,
                &mut keys,
                &ConvertOptions {
                    target,
                    compress_after: false,
                    compression: CompressOptions::default(),
                },
                &cancel,
                &mut |_| {},
                &mut |_| {},
            );
            match result {
                Ok(output) => {
                    let actual = crate::ops::container::list_entries(&output, true)?;
                    let names = actual
                        .iter()
                        .filter(|e| is_cnmt_container_entry(&e.name))
                        .map(|e| e.name.to_ascii_lowercase())
                        .collect::<std::collections::HashSet<_>>();
                    ensure!(
                        expected_names == names,
                        "Real conversion metadata set differs"
                    );
                    if target == TargetFormat::Nsp {
                        converted_nsp += 1;
                        let split_dir = temp.path().join("split");
                        match crate::ops::split::split_package(
                            &output,
                            &split_dir,
                            &resources.join("missing/hactoolnet.exe"),
                            &prod,
                            false,
                            &cancel,
                            &mut |_| {},
                            &mut |_| {},
                        ) {
                            Ok(paths) => {
                                ensure!(!paths.is_empty(), "Empty real split");
                                splits += 1;
                            }
                            Err(_) => failures += 1,
                        }
                        if program_checked + program_failed == 0 {
                            for info in infos
                                .iter()
                                .filter(|i| i.meta_type == ContentMetaType::Base)
                            {
                                let Some(c) = info.contents.iter().find(|c| {
                                    c.content_type == 1 && c.size > 0 && c.size <= 512 * 1024 * 1024
                                }) else {
                                    continue;
                                };
                                let name = format!("{}.nca", c.nca_id);
                                let Some(e) = resolve_content_entry(&actual, &name) else {
                                    continue;
                                };
                                let dir = temp.path().join("program");
                                match crate::ops::native_fs::unpack_nca_region(
                                    &output, e.offset, e.size, &dir, &keys, &cancel,
                                ) {
                                    Ok(stats) if stats.total() > 0 => program_checked += 1,
                                    _ => program_failed += 1,
                                }
                                break;
                            }
                        }
                    } else {
                        converted_xci += 1;
                    }
                    println!(
                        "STAGE343_CONVERT target={target:?} input_bytes={size} output_bytes={} cnmt={}",
                        fs::metadata(&output)?.len(),
                        names.len()
                    );
                }
                Err(_) => {
                    failures += 1;
                    println!("STAGE343_CONVERT target={target:?} input_bytes={size} failed=true");
                }
            }
        }
        crate::atomic_file::check_stable_input(&input, &guard, &stamp)?;
    }
    println!(
        "STAGE343_WORKFLOW_MATRIX nsp={converted_nsp} xci={converted_xci} splits={splits} program_ok={program_checked} program_failed={program_failed} failures={failures}"
    );
    ensure!(
        converted_nsp > 0 && converted_xci > 0 && splits > 0,
        "Real workflow matrix did not exercise every required operation"
    );
    ensure!(
        failures == 0 && program_failed == 0,
        "Real workflow matrix reported failed operations"
    );
    Ok(())
}

#[test]
#[ignore = "requires isolated dummy-key fixture and pinned LibHac compatibility helper"]
fn stage324_retired_hactool_locator_uses_only_libhac() -> Result<()> {
    let root = std::env::current_dir()?;
    let reference = root.join("_qa/stage334_metadata_edit_reference");
    let source = reference.join("plain_clear_header.nca");
    let prod = reference.join("synthetic.keys");
    let temp = tempfile::tempdir()?;
    let tools = temp.path().join("tools");
    fs::create_dir_all(&tools)?;
    let retired = tools.join("hactool.exe");
    fs::write(&retired, b"retired helper must never execute")?;
    fs::copy(
        crate::process::test_reference_libhac()?,
        tools.join("hactoolnet.exe"),
    )?;
    let cancel = AtomicBool::new(false);
    let out = temp.path().join("meta");
    let result = parse_cnmt_nca_file(&source, "fixture.cnmt.nca", &out, &retired, &prod, &cancel);
    assert_eq!(result?.raw, fs::read(reference.join("old.cnmt"))?);
    let error = crate::process::run_tool(
        &tools.join("hactoolnet.exe"),
        Vec::<std::ffi::OsString>::new(),
        None,
        &cancel,
    )
    .unwrap_err();
    assert!(error.to_string().contains("Legacy helper disabled"));
    assert_eq!(fs::read(retired)?, b"retired helper must never execute");
    println!("STAGE324_HELPER_LOCATOR libhac_enabled=false retired_unchanged=true");
    Ok(())
}

pub(crate) struct Fixture {
    pub keys: KeySet,
    pub nca: Vec<u8>,
    pub nsp: PathBuf,
    pub nsz: PathBuf,
    pub xcz: PathBuf,
    pub nca_path: PathBuf,
    pub ncz_path: PathBuf,
    pub content_paths: Vec<(String, PathBuf)>,
    pub meta_name: String,
}

pub(crate) fn fixture(root: &Path, block: bool) -> Result<Fixture> {
    fixture_with_content_headers(root, block, false)
}

pub(crate) fn fixture_with_content_headers(
    root: &Path,
    block: bool,
    valid_headers: bool,
) -> Result<Fixture> {
    let dir = root.join(if block { "block" } else { "stream" });
    fs::create_dir_all(&dir)?;
    let mut prod = HashMap::new();
    prod.insert("header_key".to_owned(), (0..32u8).collect());
    prod.insert("key_area_key_application_00".to_owned(), vec![0x31; 16]);
    let keys = KeySet {
        prod,
        title: HashMap::new(),
    };
    let section_key = [0x42u8; 16];

    let mut cnmt = vec![0u8; 0x20 + 0x38 * 3];
    cnmt[0..8].copy_from_slice(&0x0100_1234_5678_0000u64.to_le_bytes());
    cnmt[8..12].copy_from_slice(&65_536u32.to_le_bytes());
    cnmt[0x0c] = 0x80;
    cnmt[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
    let mut content_paths = Vec::new();
    for index in 0..3u8 {
        let name = format!("{:032x}.nca", u64::from(index) + 0xD00D);
        // A native XCI's verified card layout requires at least 1 MiB.
        let mut data = vec![0x43 + index; 512 * 1024 + index as usize * 0x200];
        if valid_headers {
            let mut header = [0u8; NCA_XTS_HEADER_SIZE];
            header[0x200..0x204].copy_from_slice(b"NCA3");
            header[0x208..0x210].copy_from_slice(&(data.len() as u64).to_le_bytes());
            if index == 0 {
                // A purely synthetic retail-style header for testing the
                // existing exact-vs-historical repair decision.
                header[0x230..0x238].copy_from_slice(&0x0100_1234_5678_0000u64.to_be_bytes());
            }
            nca_xts_transform(&mut header, keys.prod_key("header_key").unwrap(), true)?;
            data[..NCA_XTS_HEADER_SIZE].copy_from_slice(&header);
        }
        let off = 0x20 + index as usize * 0x38;
        cnmt[off..off + 0x20].copy_from_slice(&Sha256::digest(&data));
        cnmt[off + 0x20..off + 0x30].copy_from_slice(&hex::decode(name.trim_end_matches(".nca"))?);
        cnmt[off + 0x30..off + 0x36].copy_from_slice(&(data.len() as u64).to_le_bytes()[..6]);
        cnmt[off + 0x36] = 1;
        let file = dir.join(&name);
        fs::write(&file, &data)?;
        content_paths.push((name, file));
    }
    let payload_path = dir.join("metadata.cnmt");
    fs::write(&payload_path, &cnmt)?;
    let pfs_path = dir.join("section.pfs0");
    build_from_paths(&[("metadata.cnmt".to_owned(), payload_path)], &pfs_path)?;
    let pfs = fs::read(&pfs_path)?;
    let section_offset = NCZ_HEADER_SIZE as u64;
    let section_size = (pfs.len() as u64).div_ceil(0x200) * 0x200;
    let mut header = [0u8; NCA_XTS_HEADER_SIZE];
    header[0x200..0x204].copy_from_slice(b"NCA3");
    header[0x205] = 0; // Meta NCA.
    header[0x206] = 1;
    header[0x240..0x244].copy_from_slice(&((section_offset / 0x200) as u32).to_le_bytes());
    header[0x244..0x248]
        .copy_from_slice(&(((section_offset + section_size) / 0x200) as u32).to_le_bytes());
    header[0x320..0x330].copy_from_slice(&aes_ecb_encrypt_block(
        &section_key,
        keys.prod_key("key_area_key_application_00").unwrap(),
    )?);
    header[0x404] = 3; // AES-CTR
    header[0x540..0x548].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    nca_xts_transform(&mut header, keys.prod_key("header_key").unwrap(), true)?;
    let mut section = vec![0u8; section_size as usize];
    section[..pfs.len()].copy_from_slice(&pfs);
    let mut counter = [0u8; 16];
    // NCA stores these bytes in reverse order from the CTR counter.
    counter[..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    nca_ctr_xcrypt_range(&mut section, &section_key, &counter, section_offset)?;
    let mut nca = vec![0u8; NCZ_HEADER_SIZE];
    nca[..NCA_XTS_HEADER_SIZE].copy_from_slice(&header);
    nca.extend_from_slice(&section);
    let nca_path = dir.join("base.cnmt.nca");
    fs::write(&nca_path, &nca)?;

    let mut reader = Cursor::new(&nca);
    let plan = make_ncz_plan_from_reader(
        &mut reader,
        0,
        nca.len() as u64,
        &nca[..NCZ_HEADER_SIZE],
        &keys,
    )?;
    ensure!(
        plan.sections
            .iter()
            .any(|section| section.crypto_type == ENC_AES_CTR),
        "Fixture must exercise real NCZ AES-CTR section handling"
    );
    let mut ncz = Cursor::new(Vec::new());
    write_nca_region_to_ncz(
        &mut reader,
        0,
        nca.len() as u64,
        &plan,
        &mut ncz,
        3,
        1,
        block,
        false,
        &AtomicBool::new(false),
        |_, _| {},
    )?;
    let ncz_path = dir.join("base.cnmt.ncz");
    fs::write(&ncz_path, ncz.into_inner())?;

    let meta_name = "base.cnmt.nca".to_owned();
    let plain_files = std::iter::once((meta_name.clone(), nca_path.clone()))
        .chain(content_paths.iter().cloned())
        .collect::<Vec<_>>();
    let zipped_files = std::iter::once(("base.cnmt.ncz".to_owned(), ncz_path.clone()))
        .chain(content_paths.iter().cloned())
        .collect::<Vec<_>>();
    let nsp = dir.join("plain.nsp");
    let nsz = dir.join("compressed.nsz");
    build_from_paths(&plain_files, &nsp)?;
    build_from_paths(&zipped_files, &nsz)?;

    let secure = dir.join("secure.hfs0");
    hfs0::build_from_paths_layout(&zipped_files, &secure, 0x200, 1)?;
    let root_hfs0 = dir.join("root.hfs0");
    hfs0::build_from_paths_layout(&[("secure".to_owned(), secure)], &root_hfs0, 0x200, 1)?;
    let root_bytes = fs::read(root_hfs0)?;
    let mut image = vec![0u8; 0x200];
    image[0x100..0x104].copy_from_slice(b"HEAD");
    image[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
    image[0x138..0x140].copy_from_slice(&(root_bytes.len() as u64).to_le_bytes());
    image.extend_from_slice(&root_bytes);
    let xcz = dir.join("compressed.xcz");
    fs::write(&xcz, image)?;
    Ok(Fixture {
        keys,
        nca,
        nsp,
        nsz,
        xcz,
        nca_path,
        ncz_path,
        content_paths,
        meta_name,
    })
}

fn read_fixture_meta(path: &Path, keys: &KeySet) -> Result<CnmtInfo> {
    let entries = list_entries(path, true)?;
    let entry = entries
        .iter()
        .find(|e| is_cnmt_container_entry(&e.name))
        .context("Synthetic CNMT entry missing")?;
    read_cnmt_from_container_entry(path, entry, keys, &AtomicBool::new(false))
}

#[test]
fn stage38_encrypted_cnmt_stream_and_block_match_plain_nsp_and_xcz() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for block in [false, true] {
        let f = fixture(temp.path(), block)?;
        let plain = read_fixture_meta(&f.nsp, &f.keys)?;
        assert_eq!(plain.title_id, "0100123456780000");
        assert_eq!(plain.version, 65536);
        assert_eq!(plain.meta_type, ContentMetaType::Base);
        assert_eq!(plain.contents.len(), 3);
        let original_hash: [u8; 32] = Sha256::digest(&f.nca).into();
        for path in [&f.nsz, &f.xcz] {
            let parsed = read_fixture_meta(path, &f.keys)?;
            assert_eq!(parsed.cnmt_nca_name, f.meta_name);
            assert_eq!(parsed.title_id, plain.title_id);
            assert_eq!(parsed.version, plain.version);
            assert_eq!(parsed.raw, plain.raw);
            for (actual, expected) in parsed.contents.iter().zip(&plain.contents) {
                assert_eq!(actual.hash, expected.hash);
                assert_eq!(actual.nca_id, expected.nca_id);
                assert_eq!(actual.size, expected.size);
            }
        }
        let bytes = fs::read(&f.ncz_path)?;
        let mut restored = Vec::new();
        crate::formats::ncz_stream::decompress_ncz_region_to_nca(
            &mut Cursor::new(&bytes),
            0,
            bytes.len() as u64,
            &mut restored,
            &AtomicBool::new(false),
            |_, _| {},
        )?;
        assert_eq!(Sha256::digest(&restored).as_slice(), original_hash);
        assert_eq!(restored, f.nca);
    }
    Ok(())
}

#[test]
fn stage38_rejects_oversize_bounds_truncation_crypto_and_cancellation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let f = fixture(temp.path(), false)?;
    let nsz_before = Sha256::digest(fs::read(&f.nsz)?);
    let xcz_before = Sha256::digest(fs::read(&f.xcz)?);
    let output = temp.path().join("previous.xci");
    fs::write(&output, b"protected previous verified output")?;
    let valid_entry = list_entries(&f.nsz, true)?
        .into_iter()
        .find(|e| e.name == "base.cnmt.ncz")
        .context("Missing fixture NCZ")?;
    let outside = ContainerEntry {
        offset: fs::metadata(&f.nsz)?.len().saturating_sub(1),
        size: 32,
        ..valid_entry.clone()
    };
    assert!(
        read_cnmt_from_container_entry(&f.nsz, &outside, &f.keys, &AtomicBool::new(false)).is_err()
    );
    assert!(
        read_cnmt_from_container_entry(&f.nsz, &valid_entry, &f.keys, &AtomicBool::new(true))
            .is_err()
    );

    let valid_ncz = fs::read(&f.ncz_path)?;
    let mut cases = Vec::new();
    let mut oversized = valid_ncz.clone();
    oversized[NCZ_HEADER_SIZE + 24..NCZ_HEADER_SIZE + 32]
        .copy_from_slice(&((MAX_IN_MEMORY_CNMT_NCA + 1) as i64).to_le_bytes());
    cases.push(("over_64_mib", oversized));
    let mut unsupported = valid_ncz.clone();
    unsupported[NCZ_HEADER_SIZE + 32..NCZ_HEADER_SIZE + 40].copy_from_slice(&ENC_XTS.to_le_bytes());
    cases.push(("unsupported_xts", unsupported));
    let mut truncated = valid_ncz;
    truncated.truncate(NCZ_HEADER_SIZE + 16 + 64 + 4);
    cases.push(("truncated_stream", truncated));
    for (name, data) in cases {
        let bad_ncz = temp.path().join(format!("{name}.ncz"));
        fs::write(&bad_ncz, data)?;
        let bad_nsz = temp.path().join(format!("{name}.nsz"));
        build_from_paths(&[("base.cnmt.ncz".to_owned(), bad_ncz)], &bad_nsz)?;
        let entry = list_entries(&bad_nsz, true)?
            .into_iter()
            .next()
            .context("Missing malformed NCZ entry")?;
        let error =
            read_cnmt_from_container_entry(&bad_nsz, &entry, &f.keys, &AtomicBool::new(false))
                .expect_err("Malformed compressed CNMT accepted");
        if name == "over_64_mib" {
            assert!(error.to_string().contains("64 MiB"), "{error:#}");
        }
    }
    let mut absent_keys = f.keys.clone();
    absent_keys.prod.remove("header_key");
    assert!(
        read_cnmt_from_container_entry(&f.nsz, &valid_entry, &absent_keys, &AtomicBool::new(false))
            .is_err()
    );
    assert_eq!(Sha256::digest(fs::read(&f.nsz)?), nsz_before);
    assert_eq!(Sha256::digest(fs::read(&f.xcz)?), xcz_before);
    assert_eq!(fs::read(output)?, b"protected previous verified output");
    Ok(())
}

/// Real-world metadata audit: the known corpus contains only small plain
/// CNMT NCAs, all shorter than the mandatory 16-KiB NCZ header. Reading
/// them through the native package and standalone paths covers actual title,
/// update and DLC CNMTs without pretending a renamed NCA is valid NCZ.
#[test]
#[ignore = "requires two SHA-protected real NSZ copies in isolated Stage42 NSRP_ROOT"]
fn stage42_real_cnmt_inventory_and_short_ncz_rejection() -> Result<()> {
    let root = PathBuf::from(
        std::env::var_os("NSRP_ROOT").context("isolated Stage42 NSRP_ROOT is required")?,
    );
    ensure!(
        root.to_string_lossy().contains("STAGE42_SAFETY"),
        "Real metadata QA must not use a regular game directory as work root"
    );
    let keys = KeySet::load(&root.join("prod.keys"), Some(&root.join("title.keys")))?;
    let samples = root.join("sample");
    let packages = fs::read_dir(&samples)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|p| p.extension().and_then(|ext| ext.to_str()) == Some("nsz"))
        .collect::<Vec<_>>();
    ensure!(packages.len() == 2, "Two isolated NSZ game copies required");
    let mut count = 0usize;
    let mut first_meta = None::<(String, Vec<u8>)>;
    for package in &packages {
        let mut reader = File::open(package)?;
        let entries = list_entries(package, true)?;
        let mut local_count = 0usize;
        for entry in entries.iter().filter(|e| e.name.ends_with(".cnmt.nca")) {
            ensure!(
                entry.size < NCZ_HEADER_SIZE as u64 && entry.size >= NCA_XTS_HEADER_SIZE as u64,
                "Unexpected actual CNMT geometry: {} ({} bytes)",
                entry.name,
                entry.size
            );
            let direct =
                read_cnmt_from_container_entry(package, entry, &keys, &AtomicBool::new(false))?;
            let mut original = vec![0u8; usize::try_from(entry.size)?];
            reader.seek(std::io::SeekFrom::Start(entry.offset))?;
            reader.read_exact(&mut original)?;
            let standalone = crate::ops::native_meta::read_cnmt_from_nca_bytes(&original, &keys)?;
            ensure!(
                direct.raw == standalone
                    && direct.cnmt_nca_name == entry.name
                    && direct.title_id.len() == 16,
                "Actual encrypted CNMT differs between container and standalone reads"
            );
            if first_meta.is_none() {
                first_meta = Some((entry.name.clone(), original));
            }
            count += 1;
            local_count += 1;
        }
        ensure!(local_count > 0, "No real CNMT in an isolated sample");
    }
    ensure!(
        count >= 14,
        "Expected all 14 actual CNMT entries to be checked"
    );
    eprintln!(
        "STAGE42_REAL_PLAIN_CNMTS_PASS packages={} meta_files={count} all_below_ncz_header={NCZ_HEADER_SIZE}",
        packages.len()
    );

    let (name, bytes) = first_meta.context("No real metadata NCA")?;
    let fake = root.join("invalid.cnmt.ncz");
    fs::write(&fake, bytes)?;
    let renamed = root.join("invalid_tiny_cnmt.nsz");
    build_from_paths(&[(name.replace(".nca", ".ncz"), fake)], &renamed)?;
    let before = Sha256::digest(fs::read(&renamed)?);
    let entry = list_entries(&renamed, true)?
        .into_iter()
        .next()
        .context("Corrupt NCZ package unexpectedly empty")?;
    ensure!(
        read_cnmt_from_container_entry(&renamed, &entry, &keys, &AtomicBool::new(false)).is_err(),
        "Renamed short NCA must never pass as an actual compressed CNMT"
    );
    ensure!(
        Sha256::digest(fs::read(&renamed)?) == before,
        "Rejected compressed metadata must not mutate its container"
    );
    eprintln!("STAGE42_TINY_RETAIL_NCA_AS_NCZ_REJECT_PASS");
    Ok(())
}

// A readable metadata payload cannot establish uniqueness if a second
// declared PFS section is structurally unsupported.
#[test]
fn stage1370_metadata_requires_complete_partition_selection() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let f = fixture(temp.path(), false)?;
    let mut raw = f.nca.clone();
    let key = f
        .keys
        .prod_key("header_key")
        .context("fixture header key")?;
    nca_xts_transform(&mut raw[..NCA_XTS_HEADER_SIZE], key, false)?;
    let end = raw.len();
    raw.resize(end + 0x200, 0);
    raw[0x208..0x210].copy_from_slice(&((end + 0x200) as u64).to_le_bytes());
    raw[0x250..0x254].copy_from_slice(&((end / 0x200) as u32).to_le_bytes());
    raw[0x254..0x258].copy_from_slice(&(((end + 0x200) / 0x200) as u32).to_le_bytes());
    raw[0x602] = 1; // PartitionFS
    raw[0x603] = 2; // SHA-256
    raw[0x604] = 0x7f; // deliberately unsupported encryption
    let digest = Sha256::digest(&raw[0x600..0x800]);
    raw[0x2a0..0x2c0].copy_from_slice(&digest);
    nca_xts_transform(&mut raw[..NCA_XTS_HEADER_SIZE], key, true)?;
    let path = temp.path().join("unqualified-sibling.cnmt.nca");
    fs::write(&path, &raw)?;
    let error = read_cnmt_from_nca_region_with_cancel(&path, 0, raw.len() as u64, &f.keys, None)
        .unwrap_err();
    assert!(crate::integrity::is_mismatch(&error), "{error:#}");
    assert!(format!("{error:#}").contains("uniqueness"));
    assert_eq!(fs::read(&path)?, raw);
    Ok(())
}

#[test]
fn stage1371_raw_metadata_failure_never_materializes_native_retry() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let f = fixture(temp.path(), true)?;
    let prod = temp.path().join("synthetic.keys");
    let key_text = f
        .keys
        .prod
        .iter()
        .map(|(name, key)| format!("{name} = {}\n", hex::encode(key)))
        .collect::<String>();
    fs::write(&prod, key_text)?;
    let malformed = temp.path().join("bad.cnmt.nca");
    let bytes = vec![0x32; 0x5000];
    fs::write(&malformed, &bytes)?;
    let entry = ContainerEntry {
        name: "bad.cnmt.nca".into(),
        offset: 0,
        size: bytes.len() as u64,
    };
    let retry = temp.path().join("retry");
    let cancel = AtomicBool::new(false);
    let helper = temp.path().join("hactoolnet.exe");
    fs::write(&helper, b"never launch")?;
    let error = extract_and_parse_cnmts(
        &malformed,
        std::slice::from_ref(&entry),
        &retry,
        &helper,
        &prod,
        &cancel,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("Native metadata read failed"));
    assert_eq!(fs::read_dir(&retry)?.count(), 0);
    let mut failures = Vec::new();
    let result = extract_and_parse_cnmts_best_effort(
        &malformed,
        std::slice::from_ref(&entry),
        &retry,
        &helper,
        &prod,
        &cancel,
        &mut |_, message| failures.push(message.to_owned()),
    )?;
    assert!(result.is_empty());
    assert_eq!(failures.len(), 1);
    assert_eq!(fs::read_dir(&retry)?.count(), 0);
    assert_eq!(fs::read(&malformed)?, bytes);
    assert_eq!(fs::read(&helper)?, b"never launch");
    Ok(())
}

#[test]
fn stage6360_batch_cnmt_preserves_order_and_best_effort_failures() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let f = fixture(temp.path(), true)?;
    let prod = temp.path().join("batch.keys");
    fs::write(
        &prod,
        f.keys
            .prod
            .iter()
            .map(|(name, key)| format!("{name} = {}\n", hex::encode(key)))
            .collect::<String>(),
    )?;
    let original = fs::read(&f.nsz)?;
    let entry = list_entries(&f.nsz, true)?
        .into_iter()
        .find(|entry| is_cnmt_container_entry(&entry.name))
        .context("missing fixture metadata")?;
    let cancel = AtomicBool::new(false);
    let expected = read_cnmt_from_container_entry(&f.nsz, &entry, &f.keys, &cancel)?;
    let good = [entry.clone(), entry.clone()];
    let out = temp.path().join("batch");
    let helper = temp.path().join("missing-helper");
    let result = extract_and_parse_cnmts(&f.nsz, &good, &out, &helper, &prod, &cancel)?;
    assert_eq!(
        format!("{result:#?}"),
        format!("{:#?}", vec![expected.clone(), expected])
    );
    let bad = ContainerEntry {
        name: "bad.cnmt.nca".into(),
        offset: u64::MAX,
        size: 64,
    };
    let mixed = [entry.clone(), bad, entry];
    let mut failures = Vec::new();
    let actual = extract_and_parse_cnmts_best_effort(
        &f.nsz,
        &mixed,
        &out,
        &helper,
        &prod,
        &cancel,
        &mut |entry, _| failures.push(entry.name.clone()),
    )?;
    assert_eq!(format!("{actual:#?}"), format!("{result:#?}"));
    assert_eq!(failures, ["bad.cnmt.nca"]);
    assert!(extract_and_parse_cnmts(&f.nsz, &mixed, &out, &helper, &prod, &cancel).is_err());
    cancel.store(true, Ordering::Relaxed);
    assert!(extract_and_parse_cnmts(&f.nsz, &good, &out, &helper, &prod, &cancel).is_err());
    assert_eq!(fs::read(&f.nsz)?, original);
    Ok(())
}

#[test]
fn stage6361_metadata_batch_rejects_changed_source() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("source.nsp");
    fs::write(&path, [0u8; 64])?;
    let entry = ContainerEntry {
        name: "test.cnmt.nca".into(),
        offset: 0,
        size: 64,
    };
    let entries = [entry.clone(), entry];
    let batch = CnmtBatchSource::open(&path, &entries, true)?;
    assert!(batch.is_some());
    let cancel = AtomicBool::new(false);
    #[cfg(windows)]
    {
        // Stable Windows sharing forbids ordinary writes/deletes while
        // the inventory is being read.
        assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
        CnmtBatchSource::finish(batch, &path, &cancel)?;
    }
    #[cfg(not(windows))]
    {
        fs::write(&path, [1u8; 65])?;
        assert!(CnmtBatchSource::finish(batch, &path, &cancel).is_err());
    }
    assert!(CnmtBatchSource::open(&path, &entries[..1], true)?.is_none());
    assert!(CnmtBatchSource::open(&path, &entries, false)?.is_none());
    Ok(())
}
