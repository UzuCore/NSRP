//! Stage62 independently constructed NCA fixtures (no retail game or key).
//! Exercise the native paths that formerly could fall back to a GPL packer.
use super::*;
use crate::{
    crypto::aes_ecb_encrypt_block,
    formats::nca::decrypt_header,
    formats::pfs0::Pfs0Index,
    ops::{
        native_fs::romfs_file_index,
        native_repack::{rebuild_ivfc, verify_ivfc},
    },
};
use std::collections::HashMap;

// These tests use only independently constructed synthetic source archives.
// The external reader is invoked solely as an independent QA oracle.
fn stage590_tree(root: &Path) -> Result<std::collections::BTreeMap<String, [u8; 32]>> {
    let mut result = std::collections::BTreeMap::new();
    for file in walkdir::WalkDir::new(root) {
        let file = file?;
        if file.file_type().is_file() {
            result.insert(
                file.path()
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/"),
                Sha256::digest(fs::read(file.path())?).into(),
            );
        }
    }
    Ok(result)
}

fn stage590_reference(
    source: &Path,
    prod: &Path,
    dirs: &[(&str, &Path)],
    work: &Path,
) -> Result<()> {
    let helper = crate::process::test_reference_libhac()?;
    let profile = work.join("profile");
    fs::create_dir_all(&profile)?;
    let mut cmd = std::process::Command::new(helper);
    cmd.current_dir(work)
        .env("HOME", &profile)
        .env("USERPROFILE", &profile)
        .env("LOCALAPPDATA", &profile)
        .env("APPDATA", &profile)
        .args(["-k"])
        .arg(prod)
        .args(["--disablekeywarns", "--enablehash", "--verify", "-t", "nca"]);
    for (flag, path) in dirs {
        fs::create_dir_all(path)?;
        cmd.arg(flag).arg(path);
    }
    let result = cmd.arg(source).output()?;
    fs::write(work.join("libhac.stdout"), &result.stdout)?;
    fs::write(work.join("libhac.stderr"), &result.stderr)?;
    ensure!(
        result.status.success(),
        "Independent LibHac extraction failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "independent Stage900 compressed Type6 and mixed Manual fixtures"]
fn stage845_compressed_skip_layer_program_rebuild() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage900");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    let source = root.join("compressed_program_patch.nca");
    let base = root.join("compressed_program_base.nca");
    let before = fs::read(&source)?;
    let base_before = fs::read(&base)?;
    let extracted = temp.path().join("source");
    let stats = crate::ops::native_fs::unpack_patched_nca(
        &source, &base, &extracted, &keys, &cancel, true, true,
    )?;
    assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 4));
    let romfs = extracted.join("romfs");
    let exefs = extracted.join("exefs");
    assert_eq!(
        stage590_tree(&romfs)?,
        stage590_tree(&root.join("manual/reference/romfs"))?
    );
    fs::write(romfs.join("stage845.txt"), b"native compressed Type6")?;
    fs::write(exefs.join("main"), b"modified synthetic main")?;
    let output = temp.path().join("rebuilt.nca");
    let rebuilt = repack_nca(&source, Some(&romfs), Some(&exefs), &output, &keys, &cancel)?;
    assert_eq!((rebuilt.romfs_files, rebuilt.exefs_files), (5, 4));
    let after = fs::read(&output)?;
    let info = decrypt_header(&after, &keys)?;
    assert_eq!(&info.decrypted_header[0x602..0x606], &[0, 3, 3, 0]);
    assert!(info.decrypted_header[0x700..0x740].iter().all(|&b| b == 0));
    assert!(info.decrypted_header[0x778..0x7a0].iter().all(|&b| b == 0));
    let native = temp.path().join("native");
    crate::ops::native_fs::unpack_nca(&output, &native, &keys, &cancel)?;
    assert_eq!(
        stage590_tree(&romfs)?,
        stage590_tree(&native.join("romfs"))?
    );
    assert_eq!(
        stage590_tree(&exefs)?,
        stage590_tree(&native.join("exefs"))?
    );
    // The synthetic NPDM is intentionally not a signed executable descriptor.
    // Verify and read each filesystem, then require the exact expected
    // NPDM-only diagnostic after all file bytes have been extracted.
    stage900_program_reference(
        &output,
        &prod,
        &temp.path().join("oracle"),
        temp.path(),
        false,
    )?;
    assert_eq!(
        stage590_tree(&romfs)?,
        stage590_tree(&temp.path().join("oracle/romfs"))?
    );
    assert_eq!(
        stage590_tree(&exefs)?,
        stage590_tree(&temp.path().join("oracle/section0"))?
    );
    assert_eq!(fs::read(&source)?, before);
    assert_eq!(fs::read(&base)?, base_before);
    println!("STAGE845 compressed_type6=PASS native_and_reference_exact=true");
    Ok(())
}

fn stage900_program_reference(
    source: &Path,
    prod: &Path,
    output: &Path,
    work: &Path,
    companion: bool,
) -> Result<()> {
    fs::create_dir_all(output)?;
    let helper = crate::process::test_reference_libhac()?;
    let profile = work.join("profile");
    fs::create_dir_all(&profile)?;
    let mut cmd = std::process::Command::new(helper);
    cmd.current_dir(work)
        .env("HOME", &profile)
        .env("USERPROFILE", &profile)
        .env("LOCALAPPDATA", &profile)
        .env("APPDATA", &profile)
        .args(["-k"])
        .arg(prod)
        .args(["--disablekeywarns", "--enablehash", "--verify", "-t", "nca"])
        .arg("--section0dir")
        .arg(output.join("section0"))
        .arg("--section1dir")
        .arg(output.join("romfs"));
    if companion {
        cmd.arg("--section2dir").arg(output.join("section2"));
    }
    let result = cmd.arg(source).output()?;
    fs::write(work.join("oracle.stdout"), &result.stdout)?;
    fs::write(work.join("oracle.stderr"), &result.stderr)?;
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stdout.contains("Verifying section 0...") && stdout.contains("Verifying section 1..."));
    if companion {
        assert!(stdout.contains("Verifying section 2..."));
    }
    if !result.status.success() {
        assert!(
            stderr.contains("NPDM Stream doesn't contain NPDM file!"),
            "{stderr}"
        );
        assert_eq!(
            stderr.lines().filter(|l| l.contains("ERROR:")).count(),
            1,
            "{stderr}"
        );
    }
    assert!(
        !stdout.contains("Hash verification failed")
            && !stderr.contains("Hash verification failed")
    );
    Ok(())
}

#[test]
#[ignore = "independent Stage900 compound plain/CTR/XTS and compressed PFS0 fixtures"]
fn stage867_program_compound_partition_rebuild() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage900");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let temp = tempfile::tempdir()?;
    let cancel = AtomicBool::new(false);
    for case in [
        "xts_primary",
        "compressed_primary",
        "plain_primary",
        "compressed_xts",
    ] {
        let fixture = root.join("program").join(case);
        let source = fixture.join("source.nca");
        let original = fs::read(&source)?;
        let work = temp.path().join(case);
        fs::create_dir(&work)?;
        let selected = work.join("selected");
        let stats = crate::ops::native_fs::unpack_nca_selected(
            &source, &selected, &keys, &cancel, true, true,
        )?;
        assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 4));
        let exefs = selected.join("exefs");
        let romfs = selected.join("romfs");
        assert_eq!(
            stage590_tree(&exefs)?,
            stage590_tree(&fixture.join("reference/section0"))?
        );
        assert_eq!(
            stage590_tree(&romfs)?,
            stage590_tree(&fixture.join("reference/romfs"))?
        );
        let generic = work.join("generic");
        crate::ops::native_fs::unpack_nca(&source, &generic, &keys, &cancel)?;
        assert_eq!(
            stage590_tree(&generic.join("section2"))?,
            stage590_tree(&fixture.join("reference/section2"))?
        );
        fs::write(exefs.join("main"), vec![0x45; 98304])?;
        fs::write(exefs.join("extra.bin"), vec![0x77; 180000])?;
        let output = work.join("rebuilt.nca");
        let stats = repack_nca(&source, None, Some(&exefs), &output, &keys, &cancel)?;
        assert_eq!(stats.exefs_files, 5);
        let native = work.join("rebuilt");
        crate::ops::native_fs::unpack_nca(&output, &native, &keys, &cancel)?;
        assert_eq!(
            stage590_tree(&native.join("section0"))?,
            stage590_tree(&exefs)?
        );
        assert_eq!(
            stage590_tree(&native.join("romfs"))?,
            stage590_tree(&romfs)?
        );
        assert_eq!(
            stage590_tree(&native.join("section2"))?,
            stage590_tree(&generic.join("section2"))?
        );
        let reference = work.join("oracle");
        stage900_program_reference(&output, &prod, &reference, &work, true)?;
        for name in ["section0", "romfs", "section2"] {
            assert_eq!(
                stage590_tree(&native.join(name))?,
                stage590_tree(&reference.join(name))?
            );
        }
        let before = decrypt_header(&original, &keys)?;
        let companion = before.sections.iter().find(|s| s.index == 2).unwrap();
        let mut corrupt = original.clone();
        corrupt[companion.offset as usize] ^= 1;
        let bad = work.join("bad.nca");
        fs::write(&bad, corrupt)?;
        let rejected = work.join("rejected");
        let error =
            crate::ops::native_fs::unpack_nca_selected(&bad, &rejected, &keys, &cancel, true, true)
                .unwrap_err();
        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        assert!(!rejected.exists());
        let rejected_nca = work.join("rejected.nca");
        assert!(repack_nca(&bad, None, Some(&exefs), &rejected_nca, &keys, &cancel).is_err());
        assert!(!rejected_nca.exists());
        assert_eq!(fs::read(&source)?, original);
        println!(
            "STAGE867 {case} selected=8 rebuilt=11 independent_exact=true corruption_rejected=true"
        );
    }
    Ok(())
}

#[test]
#[ignore = "independent skip-layer fixtures; rebuilt standard CTR verified with LibHac"]
fn stage786_skip_layer_rebuild_roundtrip() -> Result<()> {
    let qa = std::env::current_dir()?.join("_qa");
    let root = qa.join("stage800");
    let prod = root.join("manual/synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let temp = tempfile::tempdir()?;
    let cancel = AtomicBool::new(false);
    for (case, source, slot, paired) in [
        ("control", root.join("control_type5.nca"), 0usize, false),
        (
            "program",
            root.join("program_type6_slot1.nca"),
            1usize,
            true,
        ),
    ] {
        let work = temp.path().join(case);
        fs::create_dir(&work)?;
        let native = work.join("native");
        let original = fs::read(&source)?;
        if paired {
            crate::ops::native_fs::unpack_patched_nca(
                &source,
                &root.join("program_base_slot1.nca"),
                &native,
                &keys,
                &cancel,
                true,
                false,
            )?;
            assert_eq!(
                stage590_tree(&native.join("romfs"))?,
                stage590_tree(&qa.join("stage424_indirect_reference/expected"))?
            );
        } else {
            crate::ops::native_fs::unpack_nca(&source, &native, &keys, &cancel)?;
            assert_eq!(
                stage590_tree(&native.join("romfs"))?,
                stage590_tree(&qa.join("stage311_ivfc_reference/plain_libhac"))?
            );
        }
        let romfs = native.join("romfs");
        fs::write(romfs.join("stage800.txt"), b"native skip-layer rebuild")?;
        if !paired {
            fs::write(romfs.join("control.nacp"), vec![0; 0x4000])?;
        }
        let output = work.join("rebuilt.nca");
        repack_nca(&source, Some(&romfs), None, &output, &keys, &cancel)?;
        let rebuilt = fs::read(&output)?;
        let info = decrypt_header(&rebuilt, &keys)?;
        let fs = &info.decrypted_header[0x400 + slot * 0x200..0x600 + slot * 0x200];
        assert_eq!(fs[2..6], [0, 3, 3, 0]);
        assert!(fs[0x100..0x140].iter().all(|b| *b == 0));
        let extracted = work.join("extracted");
        crate::ops::native_fs::unpack_nca(&output, &extracted, &keys, &cancel)?;
        assert_eq!(
            stage590_tree(&romfs)?,
            stage590_tree(&extracted.join("romfs"))?
        );
        let oracle = work.join("oracle");
        stage590_reference(
            &output,
            &prod,
            &[(
                if paired {
                    "--section1dir"
                } else {
                    "--section0dir"
                },
                &oracle,
            )],
            &work,
        )?;
        assert_eq!(stage590_tree(&romfs)?, stage590_tree(&oracle)?);
        if paired {
            let original_info = decrypt_header(&original, &keys)?;
            let old = original_info
                .sections
                .iter()
                .find(|s| s.index == 0)
                .context("Original ExeFS absent")?;
            let new = info
                .sections
                .iter()
                .find(|s| s.index == 0)
                .context("Rebuilt ExeFS absent")?;
            assert_eq!(old.size, new.size);
            assert_eq!(
                &original[old.offset as usize..(old.offset + old.size) as usize],
                &rebuilt[new.offset as usize..(new.offset + new.size) as usize]
            );
            let patch_section = original_info
                .sections
                .iter()
                .find(|s| s.index == 1)
                .context("Original RomFS absent")?;
            let header = &original_info.decrypted_header[0x600..0x800];
            let crypto_offset = u64::from_le_bytes(header[0x120..0x128].try_into()?);
            let mut damaged = original.clone();
            // Entire encrypted crypto root corrupted; cannot rebuild from
            // an invalid lookup even if caller has a modified tree.
            let start = (patch_section.offset + crypto_offset) as usize;
            for b in &mut damaged[start..start + 0x4000] {
                *b ^= 0x5a;
            }
            let bad = work.join("bad_lookup.nca");
            fs::write(&bad, damaged)?;
            let rejected = work.join("reject_lookup.nca");
            assert!(repack_nca(&bad, Some(&romfs), None, &rejected, &keys, &cancel).is_err());
            assert!(!rejected.exists());
        }
        if !paired {
            let mut damaged = original.clone();
            let info = decrypt_header(&original, &keys)?;
            let sec = &info.sections[0];
            damaged[sec.offset as usize] ^= 1;
            let bad = work.join("bad.nca");
            fs::write(&bad, damaged)?;
            let rejected = work.join("reject.nca");
            let err = repack_nca(&bad, Some(&romfs), None, &rejected, &keys, &cancel).unwrap_err();
            assert!(crate::integrity::is_mismatch(&err), "{err:#}");
            assert!(!rejected.exists());
        }
        assert_eq!(fs::read(&source)?, original);
        println!("STAGE786 {case} normalized_ctr=true reference_exact=true");
    }
    Ok(())
}

#[test]
#[ignore = "independent XTS and sparse base plus BKTR Program fixtures"]
fn stage668_mapped_base_bktr_rebuild_matches_libhac() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage680");
    let temp = tempfile::tempdir()?;
    let cancel = AtomicBool::new(false);
    for case in ["xts_base", "sparse_base"] {
        let dir = root.join(case);
        let prod = dir.join("synthetic.keys");
        let keys = KeySet::load(&prod, None)?;
        let base = dir.join("base.nca");
        let patch = dir.join("patch.nca");
        let original_base = fs::read(&base)?;
        let original_patch = fs::read(&patch)?;
        let work = temp.path().join(case);
        fs::create_dir(&work)?;
        let extracted = work.join("extracted");
        let stats = crate::ops::native_fs::unpack_patched_nca(
            &patch, &base, &extracted, &keys, &cancel, true, true,
        )?;
        assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 3));
        let romfs = extracted.join("romfs");
        let exefs = extracted.join("exefs");
        assert_eq!(
            stage590_tree(&romfs)?,
            stage590_tree(&dir.join("reference/section1"))?
        );
        fs::write(romfs.join("stage680.txt"), b"verified mapped base rebuild")?;
        let rebuilt = work.join("rebuilt.nca");
        let stats = repack_nca(&patch, Some(&romfs), Some(&exefs), &rebuilt, &keys, &cancel)?;
        assert_eq!((stats.romfs_files, stats.exefs_files), (5, 3));
        let oracle = work.join("oracle");
        let oracle_exe = work.join("oracle-exe");
        stage590_reference(
            &rebuilt,
            &prod,
            &[("--section1dir", &oracle), ("--exefsdir", &oracle_exe)],
            &work,
        )?;
        assert_eq!(stage590_tree(&oracle)?, stage590_tree(&romfs)?);
        assert_eq!(stage590_tree(&oracle_exe)?, stage590_tree(&exefs)?);
        // Overwrite a private copy of the entire mapped base section, not
        // merely a byte that the patch may have replaced. Its merged IVFC
        // must reject the altered source before extraction starts.
        let info = decrypt_header(&original_base, &keys)?;
        let section = info
            .sections
            .iter()
            .find(|s| s.index == 1)
            .context("base section missing")?;
        let mut corrupted = original_base.clone();
        let at = section.offset as usize;
        for b in &mut corrupted[at..] {
            *b ^= 0x5a;
        }
        let bad = work.join("bad-base.nca");
        fs::write(&bad, corrupted)?;
        let bad_output = work.join("reject");
        assert!(
            crate::ops::native_fs::unpack_patched_nca(
                &patch,
                &bad,
                &bad_output,
                &keys,
                &cancel,
                true,
                true
            )
            .is_err()
        );
        // The ExeFS companion can precede RomFS in a private extraction
        // tree; never mistake that partial tree for a published result.
        assert!(!bad_output.join("romfs").exists());
        assert_eq!(fs::read(&base)?, original_base);
        assert_eq!(fs::read(&patch)?, original_patch);
        println!(
            "STAGE668 {case} extracted=7 rebuilt=8 independent_exact=true corrupt_base_rejected=true bytes={}",
            stats.bytes
        );
    }
    Ok(())
}

#[test]
#[ignore = "independent authenticated sparse metadata/Control fixtures"]
fn stage632_sparse_metadata_control_rebuild_matches_libhac() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage422_sparse_extended");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    for case in ["metadata_plain", "metadata_ctr"] {
        let source = root.join(format!("{case}.nca"));
        let original = fs::read(&source)?;
        let reference = root.join(format!("{case}_libhac"));
        let old = fs::read(reference.join("fixture.cnmt"))?;
        let mut requested = old.clone();
        requested[0x28..0x2c].copy_from_slice(&0x1234567u32.to_le_bytes());
        let at = requested.len() - 32;
        let mut expected = requested.clone();
        let hash = Sha256::digest(&expected[..at]);
        expected[at..].copy_from_slice(&hash);
        let work = temp.path().join(case);
        fs::create_dir(&work)?;
        let output = crate::ops::title_support::patch_cnmt_nca(
            &source, &old, &requested, &keys, &work, &cancel,
        )?;
        let bytes = fs::read(&output)?;
        let header = decrypt_header(&bytes, &keys)?;
        assert!(
            header.decrypted_header[0x548..0x578]
                .iter()
                .all(|b| *b == 0)
        );
        assert_eq!(
            header.sections[0].encryption_type,
            if case == "metadata_plain" { 1 } else { 3 }
        );
        let oracle = work.join("oracle");
        stage590_reference(&output, &prod, &[("--section0dir", &oracle)], &work)?;
        assert_eq!(fs::read(oracle.join("fixture.cnmt"))?, expected);
        assert_eq!(
            fs::read(oracle.join("keep.bin"))?,
            fs::read(reference.join("keep.bin"))?
        );
        assert_eq!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&bytes, &keys)?,
            expected
        );
        let noop = work.join("noop.nca");
        assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &source, &old, &old, &noop, &keys, &cancel
        )?);
        assert_eq!(fs::read(noop)?, original);
        let mut bad = original.clone();
        bad[0x4000] ^= 1;
        let corrupt = work.join("bad.nca");
        fs::write(&corrupt, bad)?;
        let rejected = work.join("reject.nca");
        let err = crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &corrupt, &old, &requested, &rejected, &keys, &cancel,
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&err), "{err:#}");
        assert!(!rejected.exists());
        assert_eq!(fs::read(source)?, original);
        println!(
            "STAGE632 {case} source={} output={} two_files_exact=true no_op_exact=true corrupt_rejected=true",
            original.len(),
            bytes.len()
        );
    }
    let source = root.join("control_plain.nca");
    let original = fs::read(&source)?;
    let work = temp.path().join("control");
    fs::create_dir(&work)?;
    let input = work.join("input");
    crate::ops::native_fs::unpack_nca(&source, &input, &keys, &cancel)?;
    let romfs = input.join("romfs");
    assert_eq!(
        stage590_tree(&romfs)?,
        stage590_tree(&root.join("control_plain_libhac"))?
    );
    let mut nacp = fs::read(romfs.join("control.nacp"))?;
    nacp[..16].fill(0);
    nacp[..9].copy_from_slice(b"Stage 650");
    fs::write(romfs.join("control.nacp"), nacp)?;
    fs::write(romfs.join("added.bin"), b"sparse control rebuilt")?;
    let out = work.join("rebuilt.nca");
    let stats = repack_nca(&source, Some(&romfs), None, &out, &keys, &cancel)?;
    assert_eq!(stats.romfs_files, 2);
    let oracle = work.join("oracle");
    stage590_reference(&out, &prod, &[("--romfsdir", &oracle)], &work)?;
    assert_eq!(stage590_tree(&oracle)?, stage590_tree(&romfs)?);
    let mut bad = original.clone();
    bad[0x4000] ^= 1;
    let corrupt = work.join("bad.nca");
    fs::write(&corrupt, bad)?;
    let rejected = work.join("reject.nca");
    let err = repack_nca(&corrupt, Some(&romfs), None, &rejected, &keys, &cancel).unwrap_err();
    assert!(crate::integrity::is_mismatch(&err), "{err:#}");
    assert!(!rejected.exists());
    assert_eq!(fs::read(source)?, original);
    println!(
        "STAGE632 control_plain source={} output={} two_files_exact=true corrupt_rejected=true",
        original.len(),
        stats.bytes
    );
    Ok(())
}

#[test]
#[ignore = "independent compact compressed metadata plain/CTR/XTS fixtures"]
fn stage574_compressed_metadata_rebuild_and_expansion() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage590/fixtures");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    for case in ["meta_plain", "meta_ctr", "meta_xts"] {
        let source = root.join(format!("{case}.nca"));
        let original = fs::read(&source)?;
        let reference = root.join(format!("{case}_libhac"));
        let old = fs::read(reference.join("fixture.cnmt"))?;
        let mut requested = old.clone();
        requested[0x28..0x2c].copy_from_slice(&0x1234567u32.to_le_bytes());
        let at = requested.len() - 32;
        let mut expected = requested.clone();
        let hash = Sha256::digest(&expected[..at]);
        expected[at..].copy_from_slice(&hash);
        let work = temp.path().join(case);
        fs::create_dir(&work)?;
        let out = crate::ops::title_support::patch_cnmt_nca(
            &source, &old, &requested, &keys, &work, &cancel,
        )?;
        let rebuilt = fs::read(&out)?;
        assert!(
            rebuilt.len() < 897024,
            "Compressed metadata did not save space"
        );
        assert_eq!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&rebuilt, &keys)?,
            expected
        );
        let info = decrypt_header(&rebuilt, &keys)?;
        let sec = &info.sections[0];
        let h = &info.decrypted_header[0x400..0x600];
        assert_eq!(
            sec.encryption_type,
            match case {
                "meta_plain" => 1,
                "meta_ctr" => 3,
                _ => 2,
            }
        );
        assert!(h[0x178..0x1a0].iter().any(|b| *b != 0));
        let native = work.join("native");
        crate::ops::native_fs::unpack_nca(&out, &native, &keys, &cancel)?;
        let oracle = work.join("oracle");
        stage590_reference(&out, &prod, &[("--section0dir", &oracle)], &work)?;
        assert_eq!(
            stage590_tree(&native.join("section0"))?,
            stage590_tree(&oracle)?
        );
        assert_eq!(fs::read(oracle.join("fixture.cnmt"))?, expected);
        assert_eq!(
            fs::read(oracle.join("payload.bin"))?,
            fs::read(reference.join("payload.bin"))?
        );
        let noop = work.join("noop.nca");
        assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &source, &old, &old, &noop, &keys, &cancel
        )?);
        assert_eq!(fs::read(noop)?, original);
        let rejected = work.join("reject.nca");
        let mut bad = original.clone();
        bad[0x4000] ^= 1;
        let corrupt = work.join("corrupt.nca");
        fs::write(&corrupt, bad)?;
        let error = crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &corrupt, &old, &requested, &rejected, &keys, &cancel,
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        let mut wrong = old.clone();
        wrong[0x28] ^= 1;
        assert!(
            crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                &source, &wrong, &requested, &rejected, &keys, &cancel
            )
            .is_err()
        );
        assert!(
            crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                &source,
                &old,
                &requested,
                &rejected,
                &keys,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert!(!rejected.exists());
        assert_eq!(fs::read(&source)?, original);
        println!(
            "STAGE574 {case} source={} output={} two_files_exact=true no_op_exact=true corrupt_wrong_cancel_rejected=true",
            original.len(),
            rebuilt.len()
        );
    }
    Ok(())
}

#[test]
#[ignore = "independent compressed Control plain/CTR/XTS fixtures"]
fn stage575_compressed_control_rebuild_matches_libhac() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage590/fixtures");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    for case in ["control_plain", "control_ctr", "control_xts"] {
        let source = root.join(format!("{case}.nca"));
        let original = fs::read(&source)?;
        let work = temp.path().join(case);
        fs::create_dir(&work)?;
        let input = work.join("input");
        crate::ops::native_fs::unpack_nca(&source, &input, &keys, &cancel)?;
        let romfs = input.join("romfs");
        assert_eq!(
            stage590_tree(&romfs)?,
            stage590_tree(&root.join(format!("{case}_libhac")))?
        );
        let mut nacp = fs::read(romfs.join("control.nacp"))?;
        nacp[..16].fill(0);
        nacp[..9].copy_from_slice(b"Stage 590");
        fs::write(romfs.join("control.nacp"), nacp)?;
        fs::write(
            romfs.join("icon_AmericanEnglish.dat"),
            vec![0x39; 1_300_017],
        )?;
        fs::write(romfs.join("new.bin"), b"additional logical control file")?;
        let out = work.join("rebuilt.nca");
        let stats = repack_nca(&source, Some(&romfs), None, &out, &keys, &cancel)?;
        assert_eq!(stats.romfs_files, 4);
        let oracle = work.join("oracle");
        stage590_reference(&out, &prod, &[("--romfsdir", &oracle)], &work)?;
        assert_eq!(stage590_tree(&oracle)?, stage590_tree(&romfs)?);
        let native = work.join("native");
        crate::ops::native_fs::unpack_nca(&out, &native, &keys, &cancel)?;
        assert_eq!(
            stage590_tree(&native.join("romfs"))?,
            stage590_tree(&romfs)?
        );
        let new_info = decrypt_header(&fs::read(&out)?, &keys)?;
        assert_eq!(
            new_info.sections[0].encryption_type,
            match case {
                "control_plain" => 1,
                "control_ctr" => 3,
                _ => 2,
            }
        );
        assert!(
            new_info.decrypted_header[0x578..0x5a0]
                .iter()
                .any(|b| *b != 0)
        );
        assert!(
            stats.bytes < 1480704,
            "Compressed Control did not save space"
        );
        let rejected = work.join("reject.nca");
        let corrupt = work.join("bad.nca");
        let mut bad = original.clone();
        bad[0x4000] ^= 1;
        fs::write(&corrupt, bad)?;
        let error =
            repack_nca(&corrupt, Some(&romfs), None, &rejected, &keys, &cancel).unwrap_err();
        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        assert!(!rejected.exists());
        assert!(
            repack_nca(
                &source,
                Some(&romfs),
                None,
                &rejected,
                &keys,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert!(!rejected.exists());
        assert_eq!(fs::read(&source)?, original);
        println!(
            "STAGE575 {case} rebuilt_bytes={} four_files_exact=true full_physical_corruption_rejected=true",
            stats.bytes
        );
    }
    Ok(())
}

#[test]
#[ignore = "independently verified mixed overlay/replacement fixture"]
fn stage608_mixed_overlay_rebuild_and_plain_indirect() -> Result<()> {
    let qa = std::env::current_dir()?.join("_qa");
    let root = qa.join("stage620/mixed");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    let source = root.join("patch.nca");
    let base = root.join("base.nca");
    let original = fs::read(&source)?;
    let original_base = fs::read(&base)?;
    let input = temp.path().join("mixed");
    assert!(
        crate::ops::native_fs::unpack_patched_nca(
            &source, &base, &input, &keys, &cancel, true, true
        )
        .is_err()
    );
    assert!(!input.exists());
    crate::ops::native_fs::unpack_patched_nca_generic(&source, &base, &input, &keys, &cancel)?;
    let r1 = input.join("romfs-section1");
    let r2 = input.join("romfs-section2");
    let exefs = input.join("exefs");
    assert_eq!(
        stage590_tree(&r1)?,
        stage590_tree(&root.join("reference/section1"))?
    );
    assert_eq!(
        stage590_tree(&r2)?,
        stage590_tree(&root.join("reference/section2"))?
    );
    let secondary = stage590_tree(&r2)?;
    fs::write(r1.join("stage620.txt"), b"primary only")?;
    let rebuilt = temp.path().join("rebuilt.nca");
    let stats = repack_nca_indexed(&source, &input, Some(&exefs), &rebuilt, &keys, &cancel)?;
    assert_eq!((stats.romfs_files, stats.exefs_files), (9, 3));
    let native = temp.path().join("native");
    crate::ops::native_fs::unpack_nca(&rebuilt, &native, &keys, &cancel)?;
    let reference = temp.path().join("oracle");
    fs::create_dir(&reference)?;
    let ref1 = reference.join("s1");
    let ref2 = reference.join("s2");
    let refexe = reference.join("exefs");
    stage590_reference(
        &rebuilt,
        &prod,
        &[
            ("--section1dir", &ref1),
            ("--section2dir", &ref2),
            ("--exefsdir", &refexe),
        ],
        &reference,
    )?;
    for (expected, got, oracle) in [
        (&r1, native.join("romfs-section1"), ref1),
        (&r2, native.join("romfs-section2"), ref2),
        (&exefs, native.join("exefs"), refexe),
    ] {
        assert_eq!(stage590_tree(expected)?, stage590_tree(&got)?);
        assert_eq!(stage590_tree(expected)?, stage590_tree(&oracle)?);
    }
    assert_eq!(stage590_tree(&native.join("romfs-section2"))?, secondary);
    assert_eq!(fs::read(&base)?, original_base);
    assert_eq!(fs::read(&source)?, original);
    let info = decrypt_header(&original, &keys)?;
    let second = info.sections.iter().find(|s| s.index == 2).unwrap();
    let mut bad = original.clone();
    bad[second.offset as usize] ^= 1;
    let bad_path = temp.path().join("bad.nca");
    fs::write(&bad_path, bad)?;
    let bad_out = temp.path().join("bad-output");
    let err = crate::ops::native_fs::unpack_patched_nca_generic(
        &bad_path, &base, &bad_out, &keys, &cancel,
    )
    .unwrap_err();
    assert!(crate::integrity::is_mismatch(&err));
    // Independent LibHac-qualified plaintext indirect source. Rebuild its
    // logical RomFS without inventing an AES-CTR key or retaining the map.
    let root = qa.join("stage620/plain_program");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let source = root.join("patch.nca");
    let base = root.join("base.nca");
    let input = temp.path().join("plain");
    crate::ops::native_fs::unpack_patched_nca(&source, &base, &input, &keys, &cancel, true, false)?;
    assert_eq!(
        stage590_tree(&input.join("romfs"))?,
        stage590_tree(&root.join("reference/section1"))?
    );
    let plain = temp.path().join("plain-rebuilt.nca");
    repack_nca(
        &source,
        Some(&input.join("romfs")),
        None,
        &plain,
        &keys,
        &cancel,
    )?;
    let oracle = temp.path().join("plain-oracle");
    stage590_reference(&plain, &prod, &[("--section1dir", &oracle)], temp.path())?;
    assert_eq!(
        stage590_tree(&oracle)?,
        stage590_tree(&input.join("romfs"))?
    );
    println!(
        "STAGE608 mixed 12 files exact, secondary preserved, corrupted replacement rejected; plain indirect 4 files exact"
    );
    Ok(())
}

#[test]
#[ignore = "LibHac independent readback of newly encoded multi-leaf compressed RomFS"]
fn stage615_compressed_multileaf_control_independent_readback() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage590/fixtures");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    let source = root.join("control_ctr.nca");
    let input = temp.path().join("input");
    crate::ops::native_fs::unpack_nca(&source, &input, &keys, &cancel)?;
    let romfs = input.join("romfs");
    // >683 blocks requires multiple BucketTree entry leaves. Sparse zeros
    // and nonzero marker blocks exercise both zero and LZ4 storage entries.
    let p = romfs.join("large.bin");
    let mut f = File::create_new(&p)?;
    f.set_len(46 * 1024 * 1024 + 123)?;
    for offset in [0, 32 * 1024 * 1024, 45 * 1024 * 1024] {
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&vec![0xa6; 65536])?;
    }
    f.flush()?;
    drop(f);
    let output = temp.path().join("multi.nca");
    let stats = repack_nca(&source, Some(&romfs), None, &output, &keys, &cancel)?;
    assert!(stats.bytes < 2 * 1024 * 1024);
    let info = decrypt_header(&fs::read(&output)?, &keys)?;
    let header = &info.decrypted_header[0x400..0x600];
    let count = u32::from_le_bytes(header[0x190..0x194].try_into()?);
    assert!(count > 682);
    let oracle = temp.path().join("oracle");
    stage590_reference(&output, &prod, &[("--romfsdir", &oracle)], temp.path())?;
    assert_eq!(stage590_tree(&oracle)?, stage590_tree(&romfs)?);
    println!(
        "STAGE615 encoded_entries={count} rebuilt_bytes={} logical_payload={} LibHac_exact=true",
        stats.bytes,
        fs::metadata(p)?.len()
    );
    Ok(())
}

#[test]
#[ignore = "independent dual-overlay Program and XTS companion fixture"]
fn stage570_dual_overlay_rebuild_preserves_slot_identity() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage560/multi_v2");
    let prod = root.join("synthetic.keys");
    let keys = KeySet::load(&prod, None)?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    let source = root.join("patch.nca");
    let base = root.join("base.nca");
    let source_before = fs::read(&source)?;
    let base_before = fs::read(&base)?;
    assert!(needs_indexed_program_rebuild(&source, &keys)?);
    let input = temp.path().join("input");
    crate::ops::native_fs::unpack_patched_nca_generic(&source, &base, &input, &keys, &cancel)?;
    let r1 = input.join("romfs-section1");
    let r2 = input.join("romfs-section2");
    let exefs = input.join("exefs");
    let unchanged = stage590_tree(&r2)?;
    fs::write(r1.join("stage590.txt"), b"explicit primary-section patch")?;
    // Force XTS encryption to span several independent streaming chunks.
    fs::write(exefs.join("main"), vec![0x69; 2_300_017])?;
    let output = temp.path().join("rebuilt.nca");
    let stats = repack_nca_indexed(&source, &input, Some(&exefs), &output, &keys, &cancel)?;
    assert_eq!((stats.romfs_files, stats.exefs_files), (9, 3));
    let info = decrypt_header(&fs::read(&output)?, &keys)?;
    assert_eq!(
        info.sections
            .iter()
            .map(|s| (s.index, s.encryption_type))
            .collect::<Vec<_>>(),
        vec![(0, 2), (1, 3), (2, 3)]
    );
    let native = temp.path().join("native");
    crate::ops::native_fs::unpack_nca(&output, &native, &keys, &cancel)?;
    let reference = temp.path().join("oracle");
    fs::create_dir(&reference)?;
    let ref1 = reference.join("section1");
    let ref2 = reference.join("section2");
    let refexe = reference.join("exefs");
    stage590_reference(
        &output,
        &prod,
        &[
            ("--section1dir", &ref1),
            ("--section2dir", &ref2),
            ("--exefsdir", &refexe),
        ],
        &reference,
    )?;
    for (expected, native_dir, oracle) in [
        (&r1, native.join("romfs-section1"), ref1),
        (&r2, native.join("romfs-section2"), ref2),
        (&exefs, native.join("exefs"), refexe),
    ] {
        assert_eq!(stage590_tree(expected)?, stage590_tree(&native_dir)?);
        assert_eq!(stage590_tree(expected)?, stage590_tree(&oracle)?);
    }
    assert_eq!(stage590_tree(&native.join("romfs-section2"))?, unchanged);
    let rejected = temp.path().join("reject.nca");
    assert!(repack_nca(&source, Some(&r1), Some(&exefs), &rejected, &keys, &cancel).is_err());
    assert!(!rejected.exists());
    fs::rename(&r2, input.join("missing-slot"))?;
    assert!(repack_nca_indexed(&source, &input, Some(&exefs), &rejected, &keys, &cancel).is_err());
    assert!(!rejected.exists());
    assert_eq!(fs::read(&source)?, source_before);
    assert_eq!(fs::read(&base)?, base_before);
    println!(
        "STAGE570 9 RomFS + 3 ExeFS exact; independent section2 preserved; slot mismatch rejected"
    );
    Ok(())
}

#[test]
fn stage562_cnmt_attributes_are_not_content_size() -> Result<()> {
    let mut raw = vec![0u8; 0x20 + 0x18 + 0x38 + 32];
    raw[0x0c] = 0x80;
    raw[0x0e..0x10].copy_from_slice(&0x18u16.to_le_bytes());
    raw[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    let row = 0x38;
    raw[row + 0x30..row + 0x35].copy_from_slice(&0x12345678u64.to_le_bytes()[..5]);
    raw[row + 0x35] = 0x5a;
    raw[row + 0x36] = 1;
    let meta = crate::ops::cnmt::parse_cnmt(&raw, "synthetic.cnmt.nca")?;
    assert_eq!(meta.contents[0].size, 0x12345678);
    assert_eq!(meta.raw[row + 0x35], 0x5a);
    let id = hex::encode(&raw[row + 0x20..row + 0x30]);
    assert_eq!(
        crate::ops::title_support::find_cnmt_content_row(&raw, &id),
        Some(row)
    );
    let second = raw[row..row + 0x38].to_vec();
    raw.splice(row + 0x38..row + 0x38, second);
    raw[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
    assert!(crate::ops::title_support::find_cnmt_content_row(&raw, &id).is_none());
    Ok(())
}

fn keys() -> KeySet {
    let mut prod = HashMap::new();
    prod.insert("header_key".to_owned(), (0..32u8).collect());
    prod.insert("key_area_key_application_00".to_owned(), vec![0x73; 16]);
    KeySet {
        prod,
        title: HashMap::new(),
    }
}

#[test]
fn stage664_ambiguous_metadata_never_retries_section_zero() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("meta");
    fs::create_dir(&dir)?;
    fs::write(dir.join("one.cnmt"), vec![0u8; 0x40])?;
    fs::write(dir.join("two.cnmt"), vec![1u8; 0x40])?;
    let (mut header, section) = fake_exefs_section(&dir, temp.path())?;
    header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    let keys = keys();
    let nca = temp.path().join("ambiguous.cnmt.nca");
    synthetic_nca(&nca, &keys, 1, &[(header, section)])?;
    let error =
        crate::ops::native_meta::read_cnmt_from_nca_bytes(&fs::read(&nca)?, &keys).unwrap_err();
    assert!(crate::integrity::is_mismatch(&error), "{error:#}");
    let prod = temp.path().join("synthetic.keys");
    let body = keys
        .prod
        .iter()
        .map(|(k, v)| format!("{k} = {}\n", hex::encode(v)))
        .collect::<String>();
    fs::write(&prod, body)?;
    let helper = temp.path().join("hactoolnet.exe");
    fs::write(&helper, b"inert helper")?;
    let output = temp.path().join("no-retry");
    let error = crate::ops::cnmt::parse_cnmt_nca_file(
        &nca,
        "ambiguous.cnmt.nca",
        &output,
        &helper,
        &prod,
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert!(crate::integrity::is_mismatch(&error));
    assert!(!output.exists());
    Ok(())
}

#[test]
fn stage675_batched_hash_io_matches_independent_per_block_reference() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let bytes = (0..(5 * COPY_BUFFER + 773))
        .map(|i| ((i * 17 + i / 4096) % 251) as u8)
        .collect::<Vec<_>>();
    let path = temp.path().join("input.bin");
    fs::write(&path, &bytes)?;
    for (block, pad) in [
        (32, false),
        (64, false),
        (128, false),
        (256, false),
        (512, false),
        (4096, true),
        (65536, true),
        (1024 * 1024, false),
        (2 * 1024 * 1024, false),
        (4 * 1024 * 1024, false),
        (8 * 1024 * 1024, false),
        (16 * 1024 * 1024, false),
        (64 * 1024 * 1024, false),
    ] {
        let count = bytes.len().div_ceil(block);
        let at = aligned((count * 32) as u64, SECTOR)?;
        let expected = bytes
            .chunks(block)
            .flat_map(|chunk| {
                if pad && chunk.len() != block {
                    let mut padded = vec![0; block];
                    padded[..chunk.len()].copy_from_slice(chunk);
                    Sha256::digest(padded).to_vec()
                } else {
                    Sha256::digest(chunk).to_vec()
                }
            })
            .collect::<Vec<_>>();
        let output = temp.path().join(format!("out-{block}-{pad}"));
        let mut dst = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&output)?;
        dst.set_len(at + bytes.len() as u64)?;
        let mut src = File::open(&path)?;
        let digest = hash_layer_batches(
            &mut dst,
            Some(&mut src),
            at,
            bytes.len() as u64,
            block,
            0,
            pad,
            &AtomicBool::new(false),
        )?;
        assert_eq!(digest.as_slice(), Sha256::digest(&expected).as_slice());
        dst.flush()?;
        let raw = fs::read(&output)?;
        assert_eq!(&raw[..expected.len()], &expected);
        assert!(raw[expected.len()..at as usize].iter().all(|b| *b == 0));
        assert_eq!(&raw[at as usize..], &bytes);
        // The existing-layer path must yield the same table without copying.
        let digest = hash_layer_batches(
            &mut dst,
            None,
            at,
            bytes.len() as u64,
            block,
            0,
            pad,
            &AtomicBool::new(false),
        )?;
        assert_eq!(digest.as_slice(), Sha256::digest(&expected).as_slice());
        assert!(
            hash_layer_batches(
                &mut dst,
                None,
                at,
                bytes.len() as u64,
                block,
                0,
                pad,
                &AtomicBool::new(true)
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn stage692_verified_missing_metadata_and_control_do_not_retry_helper() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let keys = keys();
    let cancel = AtomicBool::new(false);
    let prod = temp.path().join("synthetic.keys");
    let body = keys
        .prod
        .iter()
        .map(|(k, v)| format!("{k} = {}\n", hex::encode(v)))
        .collect::<String>();
    fs::write(&prod, body)?;
    let helper = temp.path().join("hactoolnet.exe");
    fs::write(&helper, b"inert helper")?;
    let tree = temp.path().join("tree");
    fs::create_dir(&tree)?;
    fs::write(tree.join("keep.bin"), b"not CNMT or NACP")?;
    let (mut h, section) = fake_exefs_section(&tree, temp.path())?;
    h[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    let meta = temp.path().join("missing.cnmt.nca");
    synthetic_nca(&meta, &keys, 1, &[(h, section)])?;
    let dest = temp.path().join("parsed");
    let err = crate::ops::cnmt::parse_cnmt_nca_file(
        &meta,
        "missing.cnmt.nca",
        &dest,
        &helper,
        &prod,
        &cancel,
    )
    .unwrap_err();
    assert!(crate::integrity::is_mismatch(&err), "{err:#}");
    assert!(!dest.exists());
    let (h, section) = fake_romfs_section(&tree, temp.path())?;
    let ctrl = temp.path().join("control.nca");
    synthetic_nca(&ctrl, &keys, 2, &[(h, section)])?;
    let dest = temp.path().join("control");
    let err =
        crate::ops::cnmt::extract_control_romfs(&ctrl, &dest, &helper, &prod, &cancel).unwrap_err();
    assert!(crate::integrity::is_mismatch(&err), "{err:#}");
    assert!(!dest.exists());
    Ok(())
}

#[test]
fn stage596_invalid_native_cnmt_does_not_retry_helper() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("meta");
    fs::create_dir(&dir)?;
    let mut invalid = vec![0u8; 0x40];
    invalid[0x0c] = 0x80;
    invalid[0x10..0x12].copy_from_slice(&100u16.to_le_bytes());
    fs::write(dir.join("invalid.cnmt"), invalid)?;
    let (mut header, section) = fake_exefs_section(&dir, temp.path())?;
    header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    let keys = keys();
    let nca = temp.path().join("invalid.cnmt.nca");
    synthetic_nca(&nca, &keys, 1, &[(header, section)])?;
    let prod = temp.path().join("synthetic.keys");
    let body = keys
        .prod
        .iter()
        .map(|(k, v)| format!("{k} = {}\n", hex::encode(v)))
        .collect::<String>();
    fs::write(&prod, body)?;
    let helper = temp.path().join("hactoolnet.exe");
    fs::write(
        &helper,
        b"not executable; native semantic errors must not launch it",
    )?;
    let output = temp.path().join("no-retry");
    let cancel = AtomicBool::new(false);
    assert!(
        crate::ops::cnmt::parse_cnmt_nca_file(
            &nca,
            "invalid.cnmt.nca",
            &output,
            &helper,
            &prod,
            &cancel
        )
        .is_err()
    );
    assert!(!output.exists());
    let nsp = temp.path().join("invalid.nsp");
    crate::formats::pfs0::build_from_paths(&[("invalid.cnmt.nca".into(), nca)], &nsp)?;
    let entries = crate::ops::container::list_entries(&nsp, true)?;
    let error = crate::ops::cnmt::read_cnmt_from_container_entry(&nsp, &entries[0], &keys, &cancel)
        .unwrap_err();
    assert!(crate::integrity::is_mismatch(&error));
    let error =
        crate::ops::cnmt::extract_and_parse_cnmts(&nsp, &entries, &output, &helper, &prod, &cancel)
            .unwrap_err();
    assert!(crate::integrity::is_mismatch(&error));
    assert!(fs::read_dir(output)?.next().is_none());
    Ok(())
}

#[test]
fn stage130_standard_metadata_edit_and_integrity_without_helpers() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("metadata");
    fs::create_dir(&dir)?;
    // Synthetic user-created metadata, no retail assets or keys.
    let mut old = vec![0u8; 0x20 + 0x18 + 0x38 + 32];
    old[0..8].copy_from_slice(&1234u64.to_le_bytes());
    old[0x0c] = 0x80;
    old[0x0e..0x10].copy_from_slice(&0x18u16.to_le_bytes());
    old[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    let digest_at = old.len() - 32;
    let digest = Sha256::digest(&old[..digest_at]);
    old[digest_at..].copy_from_slice(&digest);
    fs::write(dir.join("fixture.cnmt"), &old)?;
    fs::write(dir.join("keep.bin"), vec![0x6au8; 1300])?;
    let (mut header, section) = fake_exefs_section(&dir, temp.path())?;
    header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    let source = temp.path().join("metadata.nca");
    let output = temp.path().join("new_meta.cnmt.nca");
    let keys = keys();
    synthetic_nca(&source, &keys, 1, &[(header, section)])?;
    let original = fs::read(&source)?;
    let mut replacement = old.clone();
    replacement[0x38..0x58].fill(0x27);
    let digest = Sha256::digest(&replacement[..digest_at]);
    let mut expected = replacement.clone();
    expected[digest_at..].copy_from_slice(&digest);
    let cancel = AtomicBool::new(false);
    let actual_path = crate::ops::title_support::patch_cnmt_nca(
        &source,
        &old,
        &replacement,
        &keys,
        temp.path(),
        &cancel,
    )?;
    assert_eq!(actual_path, output);
    let actual = fs::read(&output)?;
    assert_eq!(actual.len(), original.len());
    assert_eq!(fs::read(&source)?, original);
    assert_eq!(
        crate::ops::native_meta::read_cnmt_from_nca_bytes(&actual, &keys)?,
        expected
    );
    let second = temp.path().join("second.nca");
    assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
        &output, &expected, &expected, &second, &keys, &cancel
    )?);
    assert_eq!(fs::read(&second)?, actual);
    let corrupted = temp.path().join("bad.nca");
    let mut bad = original.clone();
    let info = decrypt_header(&bad, &keys)?;
    bad[info.sections[0].offset as usize] ^= 1;
    fs::write(&corrupted, &bad)?;
    let rejected = temp.path().join("rejected.nca");
    assert!(
        crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &corrupted,
            &old,
            &replacement,
            &rejected,
            &keys,
            &cancel
        )
        .is_err()
    );
    assert!(!rejected.exists());
    assert_eq!(fs::read(&corrupted)?, bad);
    assert!(
        crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &source,
            &old,
            &replacement,
            &rejected,
            &keys,
            &AtomicBool::new(true)
        )
        .is_err()
    );
    assert!(!rejected.exists());
    Ok(())
}

#[test]
fn stage475_production_cnmt_digest_and_integrity() -> Result<()> {
    // Same structural layout as the independently inspected production
    // Patch metadata; no retail assets or key material in this fixture.
    for (kind, ext, history_len) in [(0x80, 16usize, 0usize), (0x81, 24, 180)] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("files");
        fs::create_dir(&dir)?;
        let start = 0x20 + ext;
        let digest_at = start + 2 * 0x38 + history_len;
        let mut old = vec![0u8; digest_at + 32];
        old[0x0c] = kind;
        old[0x0e..0x10].copy_from_slice(&(ext as u16).to_le_bytes());
        old[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        if kind == 0x81 {
            old[0x2c..0x30].copy_from_slice(&(history_len as u32).to_le_bytes());
        }
        old[start + 0x36] = if kind == 0x80 { 3 } else { 1 };
        old[start + 0x38 + 0x36] = 2;
        old[start + 2 * 0x38..digest_at].fill(0x53);
        old[digest_at..].fill(0x91);
        assert_ne!(
            Sha256::digest(&old[..digest_at]).as_slice(),
            &old[digest_at..]
        );
        fs::write(dir.join("meta.cnmt"), &old)?;
        let (mut header, section) = fake_exefs_section(&dir, temp.path())?;
        header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
        let keys = keys();
        let source = temp.path().join("source.nca");
        synthetic_nca(&source, &keys, 1, &[(header, section)])?;
        let original = fs::read(&source)?;
        let mut new = old.clone();
        new[0x28..0x2c].copy_from_slice(&42u32.to_le_bytes());
        new[start..start + 0x30].fill(0x7c);
        new[start + 0x30..start + 0x35].copy_from_slice(&[12, 0, 0, 0, 0]);
        let output = temp.path().join("new.nca");
        let cancel = AtomicBool::new(false);
        assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &source, &old, &new, &output, &keys, &cancel
        )?);
        assert_eq!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&fs::read(output)?, &keys)?,
            new
        );
        assert_eq!(fs::read(&source)?, original);
        for at in [0x20, 0x2c, start + 0x35, start + 0x38, digest_at] {
            let mut bad = new.clone();
            bad[at] ^= 1;
            let rejected = temp.path().join(format!("rejected-{at}.nca"));
            assert!(!crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                &source, &old, &bad, &rejected, &keys, &cancel
            )?);
            assert!(!rejected.exists());
        }
        let mut corrupt = original.clone();
        let info = decrypt_header(&corrupt, &keys)?;
        corrupt[info.sections[0].offset as usize] ^= 1;
        let corrupt_path = temp.path().join("corrupt.nca");
        fs::write(&corrupt_path, corrupt)?;
        let rejected = temp.path().join("corrupt-output.nca");
        assert!(
            crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                &corrupt_path,
                &old,
                &new,
                &rejected,
                &keys,
                &cancel
            )
            .is_err()
        );
        assert!(!rejected.exists());
    }
    Ok(())
}

#[test]
#[ignore = "requires independently generated Stage334 metadata references"]
fn stage367_clear_header_edit_and_legacy_xor_corruption() -> Result<()> {
    use crate::ops::native_meta::read_cnmt_from_nca_bytes;
    let root = std::env::current_dir()?.join("_qa/stage334_metadata_edit_reference");
    let keys = KeySet::load(&root.join("synthetic.keys"), Some(&root.join("title.keys")))?;
    let old = fs::read(root.join("old.cnmt"))?;
    let requested = fs::read(root.join("requested.cnmt"))?;
    let expected = fs::read(root.join("expected.cnmt"))?;
    let cancel = AtomicBool::new(false);
    let temp = tempfile::tempdir()?;
    let clear = root.join("plain_clear_header.nca");
    let original = fs::read(&clear)?;
    assert_eq!(read_cnmt_from_nca_bytes(&original, &keys)?, old);
    let dest = temp.path().join("edited-clear.nca");
    assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
        &clear, &old, &requested, &dest, &keys, &cancel
    )?);
    let mut expected_file = fs::read(root.join("plain.expected.nca"))?;
    nca_xts_transform(
        &mut expected_file[..NCA_XTS_HEADER_SIZE],
        keys.prod_key("header_key").unwrap(),
        false,
    )?;
    assert_eq!(fs::read(&dest)?, expected_file);
    assert_eq!(read_cnmt_from_nca_bytes(&expected_file, &keys)?, expected);
    let mut header_bad = original.clone();
    header_bad[0x408] ^= 1;
    assert!(read_cnmt_from_nca_bytes(&header_bad, &keys).is_err());

    // Reproduce the old external plaintext/XOR writer without calling an
    // external process: use the exact payload offset in the independent
    // plain reference. It did not rebuild CNMT or filesystem hash layers,
    // and even applying CTR-style XOR to XTS ciphertext is incorrect.
    let at = original
        .windows(old.len())
        .position(|x| x == old)
        .context("Missing independent payload offset")?;
    for case in ["plain", "ctr", "xts", "managed_ctr"] {
        let source = root.join(format!("{case}.nca"));
        let original = fs::read(&source)?;
        let mut legacy = original.clone();
        for i in 0..old.len() {
            legacy[at + i] ^= old[i] ^ requested[i];
        }
        assert!(
            read_cnmt_from_nca_bytes(&legacy, &keys).is_err(),
            "Old unchecked XOR output was accepted: {case}"
        );
        let out = temp.path().join(format!("native-{case}.nca"));
        assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &source, &old, &requested, &out, &keys, &cancel
        )?);
        assert_eq!(
            fs::read(out)?,
            fs::read(root.join(format!("{case}.expected.nca")))?
        );
        assert_eq!(fs::read(source)?, original);
        println!("STAGE367_EDIT case={case} native_exact=true legacy_xor_rejected=true");
    }
    println!("STAGE367_CLEAR_HEADER exact=true corrupt_rejected=true");
    Ok(())
}

#[test]
#[ignore = "independent Stage334 plain/CTR/XTS/managed CTR metadata references"]
fn stage335_metadata_edit_matches_independent_reference_matrix() -> Result<()> {
    let root = std::env::current_dir()?.join("_qa/stage334_metadata_edit_reference");
    let rows: serde_json::Value = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    let keys = KeySet::load(&root.join("synthetic.keys"), Some(&root.join("title.keys")))?;
    let old = fs::read(root.join("old.cnmt"))?;
    let requested = fs::read(root.join("requested.cnmt"))?;
    let expected = fs::read(root.join("expected.cnmt"))?;
    let temp = tempfile::tempdir()?;
    let cancel = AtomicBool::new(false);
    for row in rows.as_array().context("Metadata reference missing")? {
        let case = row["case"].as_str().context("Metadata case missing")?;
        let source = root.join(format!("{case}.nca"));
        let original = fs::read(&source)?;
        assert_eq!(
            hex::encode(Sha256::digest(&original)),
            row["original_sha256"].as_str().unwrap()
        );
        let output = temp.path().join(format!("{case}.nca"));
        assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &source, &old, &requested, &output, &keys, &cancel
        )?);
        let actual = fs::read(&output)?;
        assert_eq!(
            hex::encode(Sha256::digest(&actual)),
            row["expected_sha256"].as_str().unwrap()
        );
        assert_eq!(actual, fs::read(root.join(format!("{case}.expected.nca")))?);
        assert_eq!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&actual, &keys)?,
            expected
        );
        assert_eq!(fs::read(&source)?, original);
        let mut corrupt = original.clone();
        corrupt[0x4000] ^= 1;
        let corrupt_path = temp.path().join(format!("{case}-bad.nca"));
        fs::write(&corrupt_path, &corrupt)?;
        let rejected = temp.path().join(format!("{case}-rejected.nca"));
        assert!(
            crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                &corrupt_path,
                &old,
                &requested,
                &rejected,
                &keys,
                &cancel
            )
            .is_err()
        );
        assert!(!rejected.exists());
        if case == "managed_ctr" {
            let mut absent = keys.clone();
            absent.title.clear();
            assert!(
                crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                    &source, &old, &requested, &rejected, &absent, &cancel
                )
                .is_err()
            );
            assert!(!rejected.exists());
        }
        println!("STAGE335_METADATA_EDIT {case} exact=true corrupt_rejected=true");
    }
    Ok(())
}

fn stage770_empty_partition() -> (Vec<u8>, Vec<u8>) {
    let mut header = vec![0u8; 0x200];
    header[..2].copy_from_slice(&2u16.to_le_bytes());
    header[2..6].copy_from_slice(&[1, 2, 3, 0]);
    header[0x28..0x2c].copy_from_slice(&512u32.to_le_bytes());
    header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    set64(&mut header, 0x30, 0);
    set64(&mut header, 0x38, 32);
    set64(&mut header, 0x40, 512);
    set64(&mut header, 0x48, 16);
    let mut data = vec![0u8; 1024];
    data[512..516].copy_from_slice(b"PFS0");
    let leaf = Sha256::digest(&data[512..528]);
    data[..32].copy_from_slice(&leaf);
    header[8..40].copy_from_slice(&Sha256::digest(leaf));
    (header, data)
}

#[test]
fn stage746_metadata_edit_preserves_verified_empty_companions() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let tree = temp.path().join("tree");
    fs::create_dir(&tree)?;
    let mut old = vec![0u8; 0x20 + 0x18 + 0x38 + 32];
    old[0x0c] = 0x80;
    old[0x0e..0x10].copy_from_slice(&0x18u16.to_le_bytes());
    old[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    let digest_at = old.len() - 32;
    let digest = Sha256::digest(&old[..digest_at]);
    old[digest_at..].copy_from_slice(&digest);
    fs::write(tree.join("meta.cnmt"), &old)?;
    let (mut h, data) = fake_exefs_section(&tree, temp.path())?;
    h[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    let keys = keys();
    let input = temp.path().join("metadata.nca");
    synthetic_nca(
        &input,
        &keys,
        1,
        &[
            stage770_empty_partition(),
            (h, data),
            stage770_empty_partition(),
        ],
    )?;
    let original = fs::read(&input)?;
    let mut replacement = old.clone();
    replacement[0x38..0x58].fill(0x7a);
    let output = temp.path().join("edited.nca");
    let cancel = AtomicBool::new(false);
    assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
        &input,
        &old,
        &replacement,
        &output,
        &keys,
        &cancel
    )?);
    let digest = Sha256::digest(&replacement[..digest_at]);
    replacement[digest_at..].copy_from_slice(&digest);
    let edited = fs::read(&output)?;
    assert_eq!(
        crate::ops::native_meta::read_cnmt_from_nca_bytes(&edited, &keys)?,
        replacement
    );
    let before = decrypt_header(&original, &keys)?;
    let after = decrypt_header(&edited, &keys)?;
    for slot in [0, 2] {
        let sec = &before.sections[slot];
        let other = &after.sections[slot];
        assert_eq!((sec.offset, sec.size), (other.offset, other.size));
        let range = sec.offset as usize..(sec.offset + sec.size) as usize;
        assert_eq!(&original[range.clone()], &edited[range]);
    }
    let mut damaged = original.clone();
    damaged[before.sections[2].offset as usize + 512] ^= 1;
    let bad = temp.path().join("bad.nca");
    fs::write(&bad, damaged)?;
    let rejected = temp.path().join("rejected.nca");
    let error = crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
        &bad,
        &old,
        &replacement,
        &rejected,
        &keys,
        &cancel,
    )
    .unwrap_err();
    assert!(crate::integrity::is_mismatch(&error), "{error:#}");
    assert!(!rejected.exists());
    assert_eq!(fs::read(&input)?, original);
    Ok(())
}

#[test]
fn stage756_program_rebuild_authenticates_empty_companion() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let tree = temp.path().join("exefs");
    fs::create_dir(&tree)?;
    fs::write(tree.join("main"), b"original main")?;
    fs::write(tree.join("main.npdm"), b"synthetic npdm")?;
    let (mut h, data) = fake_exefs_section(&tree, temp.path())?;
    h[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    let keys = keys();
    let input = temp.path().join("program.nca");
    synthetic_nca(&input, &keys, 0, &[(h, data), stage770_empty_partition()])?;
    let original = fs::read(&input)?;
    fs::write(tree.join("main"), b"changed main with extra bytes")?;
    let cancel = AtomicBool::new(false);
    let output = temp.path().join("edited.nca");
    repack_nca(&input, None, Some(&tree), &output, &keys, &cancel)?;
    let unpacked = temp.path().join("unpacked");
    crate::ops::native_fs::unpack_nca(&output, &unpacked, &keys, &cancel)?;
    assert_eq!(
        fs::read(unpacked.join("section0/main"))?,
        b"changed main with extra bytes"
    );
    assert_eq!(fs::read_dir(unpacked.join("section1"))?.count(), 0);
    let info = decrypt_header(&original, &keys)?;
    let mut bad = original.clone();
    bad[info.sections[1].offset as usize + 512] ^= 1;
    let damaged = temp.path().join("damaged.nca");
    fs::write(&damaged, bad)?;
    let rejected = temp.path().join("rejected.nca");
    let error = repack_nca(&damaged, None, Some(&tree), &rejected, &keys, &cancel).unwrap_err();
    assert!(crate::integrity::is_mismatch(&error), "{error:#}");
    assert!(!rejected.exists());
    assert_eq!(fs::read(&input)?, original);
    Ok(())
}

#[test]
fn stage165_multi_section_metadata_preserves_unselected_storage() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut sections = Vec::new();
    let mut old = vec![0u8; 0x20 + 0x18 + 0x38 + 32];
    old[0x0c] = 0x80;
    old[0x0e..0x10].copy_from_slice(&0x18u16.to_le_bytes());
    old[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    let digest_at = old.len() - 32;
    let hash = Sha256::digest(&old[..digest_at]);
    old[digest_at..].copy_from_slice(&hash);
    for i in 0..2 {
        let scratch = temp.path().join(format!("scratch{i}"));
        let dir = scratch.join("files");
        fs::create_dir_all(&dir)?;
        if i == 0 {
            fs::write(dir.join("unchanged.bin"), vec![0x4b; 1500])?;
        } else {
            fs::write(dir.join("meta.cnmt"), &old)?;
        }
        let (mut fs_header, section) = fake_exefs_section(&dir, &scratch)?;
        fs_header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
        sections.push((fs_header, section));
    }
    let input = temp.path().join("source.nca");
    let output = temp.path().join("edited.nca");
    let keys = keys();
    synthetic_nca(&input, &keys, 1, &sections)?;
    let before = fs::read(&input)?;
    let mut replacement = old.clone();
    replacement[0x38..0x58].fill(0x71);
    assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
        &input,
        &old,
        &replacement,
        &output,
        &keys,
        &AtomicBool::new(false)
    )?);
    let after = fs::read(&output)?;
    let info = decrypt_header(&before, &keys)?;
    let kept = &info.sections[0];
    let range = kept.offset as usize..(kept.offset + kept.size) as usize;
    assert_eq!(&before[range.clone()], &after[range]);
    let after_header = decrypt_header(&after, &keys)?;
    assert_eq!(
        &info.decrypted_header[0x400..0x600],
        &after_header.decrypted_header[0x400..0x600]
    );
    assert_eq!(fs::read(&input)?, before);
    let expected_digest = Sha256::digest(&replacement[..digest_at]);
    replacement[digest_at..].copy_from_slice(&expected_digest);
    assert_eq!(
        crate::ops::native_meta::read_cnmt_from_nca_bytes(&after, &keys)?,
        replacement
    );
    let ambiguous = temp.path().join("ambiguous.nca");
    synthetic_nca(
        &ambiguous,
        &keys,
        1,
        &[sections[1].clone(), sections[1].clone()],
    )?;
    let rejected = temp.path().join("rejected.nca");
    assert!(
        crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
            &ambiguous,
            &old,
            &replacement,
            &rejected,
            &keys,
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert!(!rejected.exists());
    Ok(())
}

fn fake_romfs_section(root: &Path, scratch: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let image_path = scratch.join("romfs-image.bin");
    build_romfs(root, &image_path, &AtomicBool::new(false))?;
    let image = fs::read(&image_path)?;
    let mut fs_header = vec![0u8; 0x200];
    fs_header[2..5].copy_from_slice(&[0, 3, 3]);
    fs_header[8..12].copy_from_slice(b"IVFC");
    fs_header[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
    // Initial source fixture: 512-byte hash layer and one data level.
    set64(&mut fs_header, 0x18, 0);
    set64(&mut fs_header, 0x20, 0x200);
    fs_header[0x28..0x2c].copy_from_slice(&9u32.to_le_bytes());
    set64(&mut fs_header, 0x30, 0x200);
    set64(&mut fs_header, 0x38, image.len() as u64);
    fs_header[0x40..0x44].copy_from_slice(&9u32.to_le_bytes());
    let total = aligned(0x200 + image.len() as u64, SECTOR)?;
    let mut section = vec![0u8; usize::try_from(total)?];
    section[0x200..0x200 + image.len()].copy_from_slice(&image);
    let levels = ivfc_levels(&fs_header, total)?;
    rebuild_ivfc(
        &mut section,
        &mut fs_header,
        &levels,
        &AtomicBool::new(false),
    )?;
    assert!(verify_ivfc(&section, &fs_header, &levels)?);
    Ok((fs_header, section))
}

fn fake_exefs_section(root: &Path, scratch: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let image = scratch.join("exefs-image.pfs0");
    let mut fs_header = vec![0u8; 0x200];
    fs_header[2..5].copy_from_slice(&[1, 2, 3]);
    fs_header[0x28..0x2c].copy_from_slice(&512u32.to_le_bytes());
    build_exefs_input(root, &image)?;
    let output = scratch.join("exefs-section.bin");
    let header = rebuild_exefs_section(&fs_header, &image, &output, &AtomicBool::new(false))?;
    Ok((header, fs::read(output)?))
}

fn synthetic_nca(
    output: &Path,
    keys: &KeySet,
    content_type: u8,
    parts: &[(Vec<u8>, Vec<u8>)],
) -> Result<()> {
    let header_key = keys
        .prod_key("header_key")
        .context("synthetic header key missing")?;
    let kaek = keys
        .prod_key("key_area_key_application_00")
        .context("synthetic KAEK missing")?;
    let section_key = [0x31u8; 16];
    let mut head = vec![0u8; NCA_XTS_HEADER_SIZE];
    head[0x200..0x204].copy_from_slice(b"NCA3");
    head[0x205] = content_type;
    head[0x206] = 1;
    head[0x207] = 0;
    let wrapped = aes_ecb_encrypt_block(&section_key, kaek)?;
    head[0x320..0x330].copy_from_slice(&wrapped);
    let mut body = Vec::new();
    let mut current = NCA_XTS_HEADER_SIZE as u64;
    for (index, (fs_header, plain)) in parts.iter().enumerate() {
        ensure!(index < 4, "synthetic NCA section count exceeded");
        ensure!(
            plain.len().is_multiple_of(SECTOR as usize),
            "unaligned fixture"
        );
        let fs_offset = 0x400 + index * 0x200;
        head[fs_offset..fs_offset + 0x200].copy_from_slice(fs_header);
        head[0x280 + index * 0x20..0x2a0 + index * 0x20]
            .copy_from_slice(&Sha256::digest(fs_header));
        let end = current + plain.len() as u64;
        let entry = 0x240 + index * 0x10;
        head[entry..entry + 4].copy_from_slice(&u32::try_from(current / SECTOR)?.to_le_bytes());
        head[entry + 4..entry + 8].copy_from_slice(&u32::try_from(end / SECTOR)?.to_le_bytes());
        let mut encrypted = plain.clone();
        nca_ctr_xcrypt_range(&mut encrypted, &section_key, &[0u8; 16], current)?;
        body.extend_from_slice(&encrypted);
        current = end;
    }
    head[0x208..0x210].copy_from_slice(&current.to_le_bytes());
    nca_xts_transform(&mut head, header_key, true)?;
    let mut file = File::create(output)?;
    file.write_all(&head)?;
    file.write_all(&body)?;
    file.flush()?;
    ensure!(
        file.metadata()?.len() == current,
        "synthetic NCA output mismatch"
    );
    Ok(())
}

fn verify_rebuilt_romfs(nca: &Path, keys: &KeySet, expected: &Path) -> Result<()> {
    let file = fs::read(nca)?;
    let info = decrypt_header(&file[..NCA_XTS_HEADER_SIZE], keys)?;
    assert!(info.decrypted_header[..0x200].iter().all(|byte| *byte == 0));
    let section = info
        .sections
        .iter()
        .find(|section| info.decrypted_header[0x400 + section.index * 0x200 + 2] == 0)
        .context("no RomFS section in repacked fixture")?;
    let fs_start = 0x400 + section.index * 0x200;
    let fs_header = &info.decrypted_header[fs_start..fs_start + 0x200];
    assert_eq!(
        &info.decrypted_header[0x280 + section.index * 0x20..0x2a0 + section.index * 0x20],
        Sha256::digest(fs_header).as_slice(),
    );
    let start = usize::try_from(section.offset)?;
    let end = usize::try_from(section.offset + section.size)?;
    let mut plain = file[start..end].to_vec();
    let key = derive_section_key(&info, keys)?;
    nca_ctr_xcrypt_range(&mut plain, &key, &section.counter, section.offset)?;
    let levels = ivfc_levels(fs_header, section.size)?;
    assert!(verify_ivfc(&plain, fs_header, &levels)?);
    let data = *levels.last().context("RomFS data level missing")?;
    let romfs_files = romfs_file_index(&plain, data.0, data.1)?;
    let expected_files = walkdir::WalkDir::new(expected)
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|entry| entry.file_type().is_file())
        .count();
    assert_eq!(romfs_files.len(), expected_files);
    for (relative, offset, size, _) in romfs_files {
        let expected_bytes = fs::read(expected.join(&relative))?;
        assert_eq!(size, expected_bytes.len() as u64);
        let start = usize::try_from(offset)?;
        assert_eq!(&plain[start..start + expected_bytes.len()], expected_bytes);
    }
    Ok(())
}

#[test]
fn stage62_native_control_rebuild_add_delete_resize_icon_and_nacp() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let old_romfs = tmp.path().join("control_original");
    let new_romfs = tmp.path().join("control_modified");
    fs::create_dir(&old_romfs)?;
    fs::create_dir(&new_romfs)?;
    fs::write(
        old_romfs.join("control.nacp"),
        b"original title and language\0",
    )?;
    fs::write(old_romfs.join("icon_old.dat"), vec![0x65; 127])?;
    fs::write(
        new_romfs.join("control.nacp"),
        b"new Korean-language title with longer content\0",
    )?;
    fs::write(new_romfs.join("icon_ko.dat"), vec![0x36; 64 * 1024 + 13])?;
    fs::create_dir(new_romfs.join("images"))?;
    fs::write(new_romfs.join("images").join("new.dat"), vec![0xa2; 239])?;
    let keys = keys();
    let source = tmp.path().join("control-original.nca");
    synthetic_nca(
        &source,
        &keys,
        2,
        &[fake_romfs_section(&old_romfs, tmp.path())?],
    )?;
    let before_sha = Sha256::digest(fs::read(&source)?);
    let out = tmp.path().join("control-rebuilt.nca");
    let stats = repack_nca(
        &source,
        Some(&new_romfs),
        None,
        &out,
        &keys,
        &AtomicBool::new(false),
    )?;
    assert_eq!(stats.romfs_files, 3);
    assert_eq!(stats.exefs_files, 0);
    assert_eq!(stats.bytes, fs::metadata(&out)?.len());
    assert_eq!(Sha256::digest(fs::read(&source)?), before_sha);
    verify_rebuilt_romfs(&out, &keys, &new_romfs)?;
    assert!(fs::metadata(&out)?.len() > fs::metadata(&source)?.len());
    Ok(())
}

#[test]
fn stage4247_same_size_control_streamed_edit_and_rollback() -> Result<()> {
    use crate::ops::native_repack::repack_control_same_size;

    let tmp = tempfile::tempdir()?;
    let original = tmp.path().join("original");
    let modified = tmp.path().join("modified");
    fs::create_dir(&original)?;
    fs::create_dir(&modified)?;
    let size = 1024 * 1024 + 17;
    fs::write(original.join("icon.dat"), vec![0x62; size])?;
    fs::write(modified.join("icon.dat"), vec![0x37; size])?;
    for dir in [&original, &modified] {
        fs::write(dir.join("control.nacp"), b"unchanged")?;
    }
    let keys = keys();
    let source = tmp.path().join("source.nca");
    // The small fixture helper has only 16 hash slots. Build a valid
    // larger IVFC using 128 KiB blocks to exercise the 64 KiB edit buffer.
    let image_path = tmp.path().join("large-romfs.bin");
    build_romfs(&original, &image_path, &AtomicBool::new(false))?;
    let image = fs::read(&image_path)?;
    let mut fs_header = vec![0u8; 0x200];
    fs_header[2..5].copy_from_slice(&[0, 3, 3]);
    fs_header[8..12].copy_from_slice(b"IVFC");
    fs_header[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
    set64(&mut fs_header, 0x18, 0);
    set64(&mut fs_header, 0x20, 0x200);
    fs_header[0x28..0x2c].copy_from_slice(&9u32.to_le_bytes());
    set64(&mut fs_header, 0x30, 0x200);
    set64(&mut fs_header, 0x38, image.len() as u64);
    fs_header[0x40..0x44].copy_from_slice(&17u32.to_le_bytes());
    let total = aligned(0x200 + image.len() as u64, SECTOR)?;
    let mut section = vec![0u8; usize::try_from(total)?];
    section[0x200..0x200 + image.len()].copy_from_slice(&image);
    let levels = ivfc_levels(&fs_header, total)?;
    rebuild_ivfc(
        &mut section,
        &mut fs_header,
        &levels,
        &AtomicBool::new(false),
    )?;
    synthetic_nca(&source, &keys, 2, &[(fs_header, section)])?;
    let before = Sha256::digest(fs::read(&source)?);
    let cancel = AtomicBool::new(false);
    let output = tmp.path().join("edited.nca");
    assert_eq!(
        repack_control_same_size(&source, &modified, &output, &keys, &cancel)?,
        1
    );
    assert_eq!(fs::metadata(&source)?.len(), fs::metadata(&output)?.len());
    verify_rebuilt_romfs(&output, &keys, &modified)?;
    let output_hash = Sha256::digest(fs::read(&output)?);
    fs::write(modified.join("icon.dat"), b"wrong size")?;
    let rejected = tmp.path().join("rejected.nca");
    assert!(repack_control_same_size(&source, &modified, &rejected, &keys, &cancel).is_err());
    assert!(!rejected.exists());
    assert!(repack_control_same_size(&source, &modified, &output, &keys, &cancel).is_err());
    assert_eq!(Sha256::digest(fs::read(&output)?), output_hash);
    fs::write(modified.join("icon.dat"), vec![0x37; size])?;
    assert!(
        repack_control_same_size(&source, &modified, &rejected, &keys, &AtomicBool::new(true))
            .is_err()
    );
    assert!(!rejected.exists());
    assert_eq!(Sha256::digest(fs::read(&source)?), before);
    Ok(())
}

#[test]
fn stage62_native_program_rebuild_romfs_and_exefs_without_packer() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let romfs = tmp.path().join("romfs");
    let exefs = tmp.path().join("exefs");
    fs::create_dir(&romfs)?;
    fs::create_dir(&exefs)?;
    fs::write(romfs.join("level.dat"), b"small original RomFS")?;
    fs::write(exefs.join("main"), b"original dummy Program ELF")?;
    fs::write(exefs.join("main.npdm"), b"original metadata")?;
    let original_exefs = fake_exefs_section(&exefs, tmp.path())?;
    let original_romfs = fake_romfs_section(&romfs, tmp.path())?;
    let source = tmp.path().join("program-original.nca");
    let keys = keys();
    synthetic_nca(&source, &keys, 0, &[original_exefs, original_romfs])?;
    let old_sha = Sha256::digest(fs::read(&source)?);
    fs::write(romfs.join("level.dat"), vec![0x37; 4097])?;
    fs::write(romfs.join("custom.dat"), b"new user data")?;
    fs::write(exefs.join("main.npdm"), b"updated title ID and metadata")?;
    let rebuilt = tmp.path().join("program-rebuilt.nca");
    let stats = repack_nca(
        &source,
        Some(&romfs),
        Some(&exefs),
        &rebuilt,
        &keys,
        &AtomicBool::new(false),
    )?;
    assert_eq!(stats.romfs_files, 2);
    assert_eq!(stats.exefs_files, 2);
    assert_eq!(Sha256::digest(fs::read(&source)?), old_sha);
    verify_rebuilt_romfs(&rebuilt, &keys, &romfs)?;
    let bytes = fs::read(&rebuilt)?;
    let info = decrypt_header(&bytes[..NCA_XTS_HEADER_SIZE], &keys)?;
    assert_eq!(info.content_type, 0);
    assert_eq!(info.sections.len(), 2);
    let first = &info.sections[0];
    let mut section =
        bytes[usize::try_from(first.offset)?..usize::try_from(first.offset + first.size)?].to_vec();
    nca_ctr_xcrypt_range(
        &mut section,
        &derive_section_key(&info, &keys)?,
        &first.counter,
        first.offset,
    )?;
    let fs_header = &info.decrypted_header[0x400..0x600];
    let pfs_offset = u64::from_le_bytes(fs_header[0x40..0x48].try_into()?);
    let pfs_len = u64::from_le_bytes(fs_header[0x48..0x50].try_into()?);
    let mut reader = std::io::Cursor::new(section);
    let index = Pfs0Index::parse_reader(&mut reader, pfs_offset, pfs_len)?;
    assert!(index.entries.iter().any(|entry| entry.name == "main.npdm"));
    assert!(index.entries.iter().any(|entry| entry.name == "main"));
    Ok(())
}

#[test]
fn stage62_native_repack_fails_closed_on_unsupported_or_existing_output() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let invalid = tmp.path().join("invalid.nca");
    fs::write(&invalid, vec![0xa5; 0xC00])?;
    let before = Sha256::digest(fs::read(&invalid)?);
    let romfs = tmp.path().join("romfs");
    fs::create_dir(&romfs)?;
    fs::write(romfs.join("safe.dat"), b"data")?;
    let output = tmp.path().join("untouched.nca");
    let keys = keys();
    assert!(
        repack_nca(
            &invalid,
            Some(&romfs),
            None,
            &output,
            &keys,
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert!(!output.exists());
    fs::write(&output, b"existing user content must not change")?;
    let sentinel = fs::read(&output)?;
    assert!(
        repack_nca(
            &invalid,
            Some(&romfs),
            None,
            &output,
            &keys,
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert_eq!(fs::read(&output)?, sentinel);
    assert_eq!(Sha256::digest(fs::read(&invalid)?), before);
    let cancelled = AtomicBool::new(true);
    let cancelled_out = tmp.path().join("cancelled.nca");
    assert!(
        repack_nca(
            &invalid,
            Some(&romfs),
            None,
            &cancelled_out,
            &keys,
            &cancelled
        )
        .is_err()
    );
    assert!(!cancelled_out.exists());
    Ok(())
}

#[test]
fn stage63_romfs_expansion_preserves_relocated_unmodified_aes_ctr_exefs() -> Result<()> {
    // An unchanged encrypted section can move when the preceding RomFS
    // grows. CTR depends on the absolute NCA offset, so the ciphertext
    // must be re-encrypted when the unmodified ExeFS is relocated.
    let tmp = tempfile::tempdir()?;
    let romfs = tmp.path().join("original_romfs");
    let exefs = tmp.path().join("original_exefs");
    fs::create_dir(&romfs)?;
    fs::create_dir(&exefs)?;
    fs::write(romfs.join("small.dat"), b"original tiny RomFS")?;
    fs::write(exefs.join("main"), vec![0x39; 0x1003])?;
    fs::write(exefs.join("main.npdm"), b"unchanged program metadata")?;
    let source = tmp.path().join("program-original.nca");
    let keys = keys();
    synthetic_nca(
        &source,
        &keys,
        0,
        &[
            fake_romfs_section(&romfs, tmp.path())?,
            fake_exefs_section(&exefs, tmp.path())?,
        ],
    )?;
    let original = fs::read(&source)?;
    let old_info = decrypt_header(&original[..NCA_XTS_HEADER_SIZE], &keys)?;
    assert_eq!(old_info.sections.len(), 2);
    let old_exefs = &old_info.sections[1];
    let mut old_plain = original
        [usize::try_from(old_exefs.offset)?..usize::try_from(old_exefs.offset + old_exefs.size)?]
        .to_vec();
    nca_ctr_xcrypt_range(
        &mut old_plain,
        &derive_section_key(&old_info, &keys)?,
        &old_exefs.counter,
        old_exefs.offset,
    )?;

    let modified_romfs = tmp.path().join("modified_romfs");
    fs::create_dir(&modified_romfs)?;
    fs::write(
        modified_romfs.join("small.dat"),
        vec![0x72; 1024 * 1024 + 19],
    )?;
    fs::write(modified_romfs.join("added.dat"), b"second logical asset")?;
    let rebuilt = tmp.path().join("rebuilt.nca");
    let stats = repack_nca(
        &source,
        Some(&modified_romfs),
        None,
        &rebuilt,
        &keys,
        &AtomicBool::new(false),
    )?;
    assert_eq!(stats.romfs_files, 2);
    assert_eq!(stats.exefs_files, 0);
    verify_rebuilt_romfs(&rebuilt, &keys, &modified_romfs)?;

    let output = fs::read(&rebuilt)?;
    let new_info = decrypt_header(&output[..NCA_XTS_HEADER_SIZE], &keys)?;
    let new_exefs = &new_info.sections[1];
    assert!(new_exefs.offset > old_exefs.offset);
    assert_eq!(new_exefs.size, old_exefs.size);
    let mut new_plain = output
        [usize::try_from(new_exefs.offset)?..usize::try_from(new_exefs.offset + new_exefs.size)?]
        .to_vec();
    nca_ctr_xcrypt_range(
        &mut new_plain,
        &derive_section_key(&new_info, &keys)?,
        &new_exefs.counter,
        new_exefs.offset,
    )?;
    assert_eq!(new_plain, old_plain, "relocation must preserve ExeFS bytes");
    assert_eq!(fs::read(&source)?, original, "input must stay read-only");
    Ok(())
}
