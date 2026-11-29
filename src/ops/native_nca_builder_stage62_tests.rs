//! Stage62 independently constructed NCA fixtures (no retail game or key).
//! Exercise the native paths that formerly could fall back to a GPL packer.
use super::*;
use crate::{
    crypto::aes_ecb_encrypt_block,
    formats::pfs0::Pfs0Index,
    ops::{
        native_fs::romfs_file_index,
        native_repack::{rebuild_ivfc, verify_ivfc},
    },
};
use std::collections::HashMap;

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
