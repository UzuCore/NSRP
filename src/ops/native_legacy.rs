//! Read-only compatibility adapter for LibHac's historical NCA storage rules.
//! Reference: LibHac fefa38ff, Tools/FsSystem/NcaUtils/Nca.cs and NcaHeader.cs (MIT).
//! Keep the authenticated on-disk FS descriptors unchanged. The NCA0 logical
//! section view deliberately never enters the general writer or BKTR planner.

use crate::{
    crypto::aes_ecb_decrypt_block,
    formats::nca::{NCA_XTS_HEADER_SIZE, NcaInfo, parse_decrypted_header, read_extraction_header},
    keys::KeySet,
    ops::{
        native_compressed::validate_standalone_compressed_layout,
        native_meta::{XtsSectionState, partitionfs_integrity_required},
        native_sparse::{supports_sparse, validate_region_for_read},
    },
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy)]
pub(crate) enum StandaloneStorage {
    Native,
    Plain,
    Nca0BodyXts([u8; 32]),
}
impl StandaloneStorage {
    pub(crate) fn is_legacy(self) -> bool {
        !matches!(self, Self::Native)
    }
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<()> {
    ensure!(
        !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
        "operation cancelled"
    );
    Ok(())
}

fn declared_extents(info: &NcaInfo, size: u64, min_offset: u64) -> Result<()> {
    let h = &info.decrypted_header;
    let declared = u64::from_le_bytes(h[0x208..0x210].try_into()?);
    let mut extents = info
        .sections
        .iter()
        .map(|s| (s.offset, s.offset + s.size))
        .collect::<Vec<_>>();
    extents.sort_unstable();
    crate::integrity::require_match(
        h[0x204] <= 1
            && h[0x205] <= 5
            && !extents.is_empty()
            && declared >= min_offset
            && declared <= size
            && extents.first().is_some_and(|r| r.0 >= min_offset)
            && extents.last().is_some_and(|r| r.1 <= declared)
            && extents.windows(2).all(|w| w[0].1 <= w[1].0),
        "Legacy NCA extent or content type invalid",
    )?;
    Ok(())
}

fn clear_sparse_section(
    info: &NcaInfo,
    section: &crate::formats::nca::NcaSection,
    size: u64,
) -> bool {
    let at = 0x400 + section.index * 0x200;
    supports_sparse(&info.decrypted_header[at..at + 0x200], section, info, size)
}
fn validate_clear_extents(info: &NcaInfo, size: u64) -> Result<()> {
    // Virtual sparse offsets need not fit in the physical archive.
    // The ordinary extent check is still mandatory for other layouts.
    if info
        .sections
        .iter()
        .any(|s| clear_sparse_section(info, s, size))
    {
        validate_region_for_read(info, size)
    } else {
        declared_extents(info, size, NCA_XTS_HEADER_SIZE as u64)
    }
}
fn ordinary_extensions(fs: &[u8]) -> bool {
    fs[5] == 0
        && fs[0x100..0x140].iter().all(|&b| b == 0)
        && fs[0x148..0x178].iter().all(|&b| b == 0)
        && fs[0x1a0..0x200].iter().all(|&b| b == 0)
}
fn require_ordinary_authenticated_fs(
    fs: &[u8],
    digest: &[u8],
    size: u64,
    clear: bool,
) -> Result<()> {
    ensure!(
        digest.iter().any(|&b| b != 0),
        "Legacy NCA has no qualified filesystem header digest"
    );
    crate::integrity::require_match(
        digest == Sha256::digest(fs).as_slice(),
        "Legacy NCA filesystem header digest mismatch",
    )?;
    ensure!(
        u16::from_le_bytes(fs[..2].try_into()?) == 2
            && (matches!(fs[4], 1..=3) || (clear && fs[4] == 5))
            && ordinary_extensions(fs),
        "Unqualified legacy NCA storage layers"
    );
    if fs[0x178..0x1a0].iter().any(|&b| b != 0) {
        validate_standalone_compressed_layout(fs, size)?;
    }
    match (fs[2], fs[3]) {
        (1, 2) => ensure!(
            partitionfs_integrity_required(fs, digest)?,
            "Legacy PartitionFS must be authenticated"
        ),
        (0, 3) => ensure!(
            &fs[8..12] == b"IVFC"
                && fs[0x10..0x14] == 32u32.to_le_bytes()
                && fs[0xc8..0xe8].iter().any(|&b| b != 0),
            "Legacy RomFS must be authenticated"
        ),
        _ => bail!("Unsupported legacy NCA filesystem/hash pair"),
    }
    Ok(())
}

fn nca0_body_key(info: &NcaInfo, keys: &KeySet) -> Result<[u8; 32]> {
    let h = &info.decrypted_header;
    ensure!(
        info.rights_id.iter().all(|&b| b == 0) && info.key_area_index <= 2,
        "Unsupported NCA0 key-area layout"
    );
    // Original NcaHeader.DetectNcaVersion: the RSA-OAEP variant uses the
    // tail of the key area. Use explicitly supplied RSA parameters and
    // the same OAEP-SHA256 transform. Never embed the upstream key data.
    if h[0x380..0x390].iter().any(|&b| b != 0) {
        return validate_body_key(crate::ops::native_beta_rsa::decrypt_nca0_key_area(
            &h[0x300..0x400],
            keys,
        )?);
    }
    const FIXED_BODY_KEY_HASH: [u8; 32] = [
        0x9a, 0xbb, 0xd2, 0x11, 0x86, 0x00, 0x21, 0x9d, 0x7a, 0xdc, 0x5b, 0x43, 0x95, 0xf8, 0x4e,
        0xfd, 0xff, 0x6b, 0x25, 0xef, 0x9f, 0x96, 0x85, 0x28, 0x18, 0x9e, 0x76, 0xb0, 0x92, 0xf0,
        0x6a, 0xcb,
    ];
    // LibHac's fixed-key case is self-contained: the known SHA-256
    // fingerprint identifies the two plaintext slots already in the input.
    // No private key material is embedded or copied from the reference.
    if Sha256::digest(&h[0x300..0x320]).as_slice() == FIXED_BODY_KEY_HASH {
        return validate_body_key(h[0x300..0x320].try_into()?);
    }
    let kind = ["application", "ocean", "system"][usize::from(info.key_area_index)];
    let name = format!("key_area_key_{kind}_{:02x}", info.key_generation.max(1) - 1);
    let kek = keys.prod_key(&name).context("NCA0 key-area key missing")?;
    ensure!(kek.len() == 16, "Invalid NCA0 key-area key length");
    let mut key = [0u8; 32];
    for i in 0..2 {
        let slot = &h[0x300 + i * 16..0x310 + i * 16];
        ensure!(slot.iter().any(|&b| b != 0), "NCA0 XTS key slot empty");
        key[i * 16..(i + 1) * 16].copy_from_slice(&aes_ecb_decrypt_block(slot, kek)?);
    }
    validate_body_key(key)
}

fn validate_body_key(key: [u8; 32]) -> Result<[u8; 32]> {
    ensure!(key[..16] != key[16..], "NCA0 XTS key halves must differ");
    Ok(key)
}

/// Read only an already bounded source region. Clear NCA2 and ordinary
/// clear NCA3 data retain their original crypto flags but are NOT decrypted
/// a second time (LibHac OpenRawStorage). NCA0 body XTS starts at 0x400,
/// not at the section; IVFC offsets start after its local FS header.
pub(crate) fn read_standalone_info<R: Read + Seek>(
    file: &mut R,
    base: u64,
    size: u64,
    header: &[u8; NCA_XTS_HEADER_SIZE],
    keys: &KeySet,
    cancel: Option<&AtomicBool>,
) -> Result<(NcaInfo, StandaloneStorage)> {
    check_cancel(cancel)?;
    let clear_magic = &header[0x200..0x204];
    let clear = matches!(clear_magic, b"NCA0" | b"NCA2" | b"NCA3");
    let mut info = if matches!(clear_magic, b"NCA0" | b"NCA2") {
        parse_decrypted_header(header.to_vec(), true)?
    } else {
        read_extraction_header(header, keys)?
    };
    let magic = &info.decrypted_header[0x200..0x204];
    if magic == b"NCA0" {
        declared_extents(&info, size, 0x400)?;
        let storage = if clear {
            StandaloneStorage::Plain
        } else {
            StandaloneStorage::Nca0BodyXts(nca0_body_key(&info, keys)?)
        };
        let mut xts = match storage {
            StandaloneStorage::Nca0BodyXts(key) => Some(XtsSectionState::new(&key)?),
            _ => None,
        };
        for section in &mut info.sections {
            check_cancel(cancel)?;
            ensure!(
                section.size >= 0x400 && section.offset.is_multiple_of(0x200),
                "Truncated NCA0 section"
            );
            let mut fs = [0u8; 0x200];
            if let Some(state) = xts.as_mut() {
                state.read_at(
                    file,
                    base.checked_add(0x400)
                        .context("NCA0 body offset overflow")?,
                    section.offset - 0x400,
                    &mut fs,
                )?;
            } else {
                file.seek(SeekFrom::Start(
                    base.checked_add(section.offset)
                        .context("NCA0 section offset overflow")?,
                ))?;
                file.read_exact(&mut fs)?;
            }
            let hash_at = 0x280 + section.index * 32;
            require_ordinary_authenticated_fs(
                &fs,
                &info.decrypted_header[hash_at..hash_at + 32],
                if fs[2] == 0 {
                    section.size - 0x200
                } else {
                    section.size
                },
                clear,
            )?;
            let at = 0x400 + section.index * 0x200;
            info.decrypted_header[at..at + 0x200].copy_from_slice(&fs);
            section.encryption_type = fs[4];
            if fs[2] == 0 {
                section.offset += 0x200;
                section.size -= 0x200;
            } else {
                // PartitionFS verification starts at the raw section. Its
                // declared hash/data extents cannot include the FS header.
                ensure!(
                    u64::from_le_bytes(fs[0x30..0x38].try_into()?) >= 0x200
                        && u64::from_le_bytes(fs[0x40..0x48].try_into()?) >= 0x200,
                    "NCA0 PartitionFS aliases its filesystem header"
                );
            }
        }
        return Ok((info, storage));
    }
    // Old normal NCA3 clear descriptors with encryption None keep their
    // existing behavior. This adapter covers authentic clear CTR/XTS data,
    // and does not reinterpret sparse/indirect or hybrid encrypted bodies.
    if clear
        && (magic == b"NCA2"
            || (magic == b"NCA3"
                && info
                    .sections
                    .iter()
                    .any(|s| matches!(s.encryption_type, 2 | 3 | 5))
                && info.sections.iter().all(|s| {
                    clear_sparse_section(&info, s, size)
                        || ordinary_extensions(
                            &info.decrypted_header
                                [0x400 + s.index * 0x200..0x600 + s.index * 0x200],
                        )
                })))
    {
        validate_clear_extents(&info, size)?;
        for s in &info.sections {
            if clear_sparse_section(&info, s, size) {
                continue;
            }
            let at = 0x400 + s.index * 0x200;
            let hash = 0x280 + s.index * 32;
            require_ordinary_authenticated_fs(
                &info.decrypted_header[at..at + 0x200],
                &info.decrypted_header[hash..hash + 32],
                s.size,
                true,
            )?;
        }
        return Ok((info, StandaloneStorage::Plain));
    }
    validate_region_for_read(&info, size)?;
    Ok((info, StandaloneStorage::Native))
}

/// Paired storage has its own explicit entry point. A clear Type4 archive
/// is not a standalone filesystem: it still needs its relocation table.
/// All companion headers and bounds must be authenticated before opening it.
pub(crate) fn read_pair_patch_info<R: Read + Seek>(
    file: &mut R,
    base: u64,
    size: u64,
    header: &[u8; NCA_XTS_HEADER_SIZE],
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<(NcaInfo, StandaloneStorage)> {
    check_cancel(Some(cancel))?;
    if matches!(&header[0x200..0x204], b"NCA2" | b"NCA3") {
        let info = parse_decrypted_header(header.to_vec(), true)?;
        if info
            .sections
            .iter()
            .any(|s| matches!(s.encryption_type, 4 | 6))
        {
            validate_clear_extents(&info, size)?;
            for s in &info.sections {
                let at = 0x400 + s.index * 0x200;
                let hash = 0x280 + s.index * 32;
                let fs = &info.decrypted_header[at..at + 0x200];
                let digest = &info.decrypted_header[hash..hash + 32];
                if matches!(s.encryption_type, 4 | 6) {
                    crate::integrity::require_match(
                        digest == Sha256::digest(fs).as_slice(),
                        "Clear BKTR filesystem header digest mismatch",
                    )?;
                    ensure!(
                        u16::from_le_bytes(fs[..2].try_into()?) == 2
                            && fs[2..4] == [0, 3]
                            && (fs[4] == 4
                                || crate::formats::bktr::supports_skip_hash_indirect(fs, s.size))
                            && &fs[8..12] == b"IVFC"
                            && fs[0xc8..0xe8].iter().any(|&b| b != 0)
                            && fs[0x148..0x178].iter().all(|&b| b == 0),
                        "Unsupported clear BKTR storage layers"
                    );
                } else if !clear_sparse_section(&info, s, size) {
                    require_ordinary_authenticated_fs(fs, digest, s.size, true)?;
                }
            }
            return Ok((info, StandaloneStorage::Plain));
        }
        // Plain indirect without a crypto tree uses the native clear
        // reader, not the standalone adapter's non-indirect profile.
        if info.sections.iter().any(|s| {
            let at = 0x400 + s.index * 0x200;
            crate::formats::bktr::plain_indirect_extent(
                &info.decrypted_header[at..at + 0x200],
                s.size,
            )
            .is_some()
        }) {
            validate_clear_extents(&info, size)?;
            for s in &info.sections {
                let at = 0x400 + s.index * 0x200;
                let fs = &info.decrypted_header[at..at + 0x200];
                let ha = 0x280 + s.index * 32;
                let digest = &info.decrypted_header[ha..ha + 32];
                if crate::formats::bktr::plain_indirect_extent(fs, s.size).is_some() {
                    crate::integrity::require_match(
                        digest == Sha256::digest(fs).as_slice(),
                        "Clear indirect filesystem header digest mismatch",
                    )?;
                } else if !clear_sparse_section(&info, s, size) {
                    require_ordinary_authenticated_fs(fs, digest, s.size, true)?;
                }
            }
            return Ok((info, StandaloneStorage::Plain));
        }
    }
    read_standalone_info(file, base, size, header, keys, Some(cancel))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{aes_ecb_encrypt_block, nca_xts_transform},
        formats::pfs0::build_from_paths,
        ops::{
            native_fs::{unpack_nca_region, unpack_nca_selected},
            native_meta::{read_cnmt_from_nca_bytes, read_cnmt_from_nca_reader},
        },
    };
    use std::{fs, io::Cursor, path::Path};

    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// Deterministic small archive generator, using only artificial keys.
    /// Keep the independent LibHac fixture test below as the parity oracle.
    fn sample(version: u8, enc: u8, encrypted: bool) -> Result<(Vec<u8>, KeySet, Vec<u8>)> {
        let q = tempfile::tempdir()?;
        let expected = vec![0x19; 0x70];
        let cnmt = q.path().join("fixture.cnmt");
        fs::write(&cnmt, &expected)?;
        let pfs = q.path().join("pfs.bin");
        build_from_paths(&[("fixture.cnmt".into(), cnmt)], &pfs)?;
        let pfs = fs::read(pfs)?;
        let table: Vec<u8> = pfs
            .chunks(64)
            .flat_map(|x| Sha256::digest(x).to_vec())
            .collect();
        let local = version == 0;
        let hash_offset = if local { 0x200 } else { 0 };
        let pfs_offset = hash_offset + 0x200;
        let section_size = (pfs_offset + pfs.len()).div_ceil(0x200) * 0x200;
        let start = if local { 0x800 } else { 0x4000 };
        let total = (start + section_size).max(NCA_XTS_HEADER_SIZE);
        let mut raw = vec![0u8; total];
        raw[0x200..0x204].copy_from_slice(&[b'N', b'C', b'A', b'0' + version]);
        raw[0x205] = 1;
        put64(&mut raw, 0x208, total as u64);
        put32(&mut raw, 0x240, (start / 512) as u32);
        put32(&mut raw, 0x244, ((start + section_size) / 512) as u32);
        let mut fs_header = [0u8; 512];
        fs_header[..6].copy_from_slice(&[2, 0, 1, 2, enc, 0]);
        fs_header[8..40].copy_from_slice(&Sha256::digest(&table));
        put32(&mut fs_header, 0x28, 64);
        put32(&mut fs_header, 0x2c, 2);
        put64(&mut fs_header, 0x30, hash_offset as u64);
        put64(&mut fs_header, 0x38, table.len() as u64);
        put64(&mut fs_header, 0x40, pfs_offset as u64);
        put64(&mut fs_header, 0x48, pfs.len() as u64);
        raw[0x280..0x2a0].copy_from_slice(&Sha256::digest(fs_header));
        let at = if local { start } else { 0x400 };
        raw[at..at + 512].copy_from_slice(&fs_header);
        raw[start + hash_offset..start + hash_offset + table.len()].copy_from_slice(&table);
        raw[start + pfs_offset..start + pfs_offset + pfs.len()].copy_from_slice(&pfs);
        let mut keys = KeySet::default();
        if encrypted {
            assert!(local);
            let header_key: Vec<u8> = (1..33).collect();
            let kek = [0x31; 16];
            let body_key: Vec<u8> = (65..97).collect();
            for i in 0..2 {
                raw[0x300 + i * 16..0x310 + i * 16].copy_from_slice(&aes_ecb_encrypt_block(
                    &body_key[i * 16..(i + 1) * 16],
                    &kek,
                )?);
            }
            nca_xts_transform(&mut raw[..0x400], &header_key, true)?;
            nca_xts_transform(&mut raw[0x400..], &body_key, true)?;
            keys.prod.insert("header_key".into(), header_key);
            keys.prod
                .insert("key_area_key_application_00".into(), kek.to_vec());
        }
        Ok((raw, keys, expected))
    }

    #[test]
    fn stage4211_clear_nca2_nca3_never_decrypt_plaintext_twice() -> Result<()> {
        for version in [2, 3] {
            for enc in [1, 2, 3] {
                let (raw, keys, expected) = sample(version, enc, false)?;
                assert_eq!(read_cnmt_from_nca_bytes(&raw, &keys)?, expected);
                // Container-relative position must not change the logical
                // crypto origin or permit reads outside the bounded NCA.
                let mut package = vec![0xA5; 0x2000];
                package.extend_from_slice(&raw);
                let total = package.len() as u64;
                assert_eq!(
                    read_cnmt_from_nca_reader(
                        &mut Cursor::new(&package),
                        total,
                        0x2000,
                        raw.len() as u64,
                        &keys,
                        None
                    )?,
                    expected
                );
                let mut corrupt = raw.clone();
                corrupt[0x4200 + 17] ^= 1;
                assert!(crate::integrity::is_mismatch(
                    &read_cnmt_from_nca_bytes(&corrupt, &keys).unwrap_err()
                ));
                let mut bad_header = raw.clone();
                bad_header[0x405] ^= 1;
                assert!(crate::integrity::is_mismatch(
                    &read_cnmt_from_nca_bytes(&bad_header, &keys).unwrap_err()
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn stage4212_nca0_body_xts_nonzero_origin_and_corruption() -> Result<()> {
        for encrypted in [false, true] {
            let (raw, keys, expected) = sample(0, 2, encrypted)?;
            assert_eq!(read_cnmt_from_nca_bytes(&raw, &keys)?, expected);
            let q = tempfile::tempdir()?;
            let mut embedded = vec![0x44; 0x600];
            embedded.extend_from_slice(&raw);
            let path = q.path().join("embedded.bin");
            fs::write(&path, &embedded)?;
            let cancel = AtomicBool::new(false);
            let out = q.path().join("out");
            let stat = unpack_nca_region(&path, 0x600, raw.len() as u64, &out, &keys, &cancel)?;
            assert_eq!(stat.pfs0_files, 1);
            assert_eq!(fs::read(out.join("section0/fixture.cnmt"))?, expected);
            assert_eq!(fs::read(&path)?, embedded);
            let mut corrupt = raw.clone();
            corrupt[0xc00 + 17] ^= 1;
            assert!(crate::integrity::is_mismatch(
                &read_cnmt_from_nca_bytes(&corrupt, &keys).unwrap_err()
            ));
            let mut bad_header = raw.clone();
            bad_header[0x800 + 17] ^= 1;
            assert!(crate::integrity::is_mismatch(
                &read_cnmt_from_nca_bytes(&bad_header, &keys).unwrap_err()
            ));
            cancel.store(true, Ordering::Relaxed);
            assert!(
                unpack_nca_region(
                    &path,
                    0x600,
                    raw.len() as u64,
                    &q.path().join("cancelled"),
                    &keys,
                    &cancel
                )
                .is_err()
            );
            assert!(!q.path().join("cancelled").exists());
        }
        Ok(())
    }

    #[test]
    fn stage4213_legacy_extent_overlap_and_wrong_key_rejected() -> Result<()> {
        let (raw, _, _) = sample(0, 2, false)?;
        let keys = KeySet::default();
        let mut overlap = raw.clone();
        let extent = overlap[0x240..0x248].to_vec();
        overlap[0x250..0x258].copy_from_slice(&extent);
        assert!(read_cnmt_from_nca_bytes(&overlap, &keys).is_err());
        let mut aliased = raw.clone();
        put32(&mut aliased, 0x240, 1);
        assert!(read_cnmt_from_nca_bytes(&aliased, &keys).is_err());
        let mut truncated = raw.clone();
        truncated.pop();
        assert!(read_cnmt_from_nca_bytes(&truncated, &keys).is_err());
        let (encrypted, mut keys, _) = sample(0, 2, true)?;
        keys.prod
            .insert("key_area_key_application_00".into(), vec![0x77; 16]);
        assert!(read_cnmt_from_nca_bytes(&encrypted, &keys).is_err());
        Ok(())
    }

    fn hashes(root: &Path) -> Result<std::collections::BTreeMap<String, String>> {
        let mut out = std::collections::BTreeMap::new();
        for item in walkdir::WalkDir::new(root) {
            let item = item?;
            if item.file_type().is_file() {
                let name = item
                    .path()
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(name, hex::encode(Sha256::digest(fs::read(item.path())?)));
            }
        }
        Ok(out)
    }

    #[test]
    #[ignore = "requires independent LibHac synthetic reference outputs"]
    fn stage4214_libhac_legacy_native_reference_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4211-libhac-native/fixtures");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("oracle_matrix.json"))?)?;
        let temp = tempfile::tempdir()?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let no_keys = KeySet::default();
        let cancel = AtomicBool::new(false);
        let helper = temp.path().join("hactoolnet.exe");
        fs::write(&helper, b"inert reference; never executable")?;
        let mut count = 0;
        let mut metadata_workflows = 0;
        let mut control_workflows = 0;
        for row in rows {
            let case = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let folder = root.join(case);
            let path = folder.join("input.nca");
            let raw = fs::read(&path)?;
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                row["sha256"]
                    .as_str()
                    .context("missing oracle source hash")?
            );
            let use_keys = if case.starts_with("encrypted_") {
                &keys
            } else {
                &no_keys
            };
            let out = temp.path().join(case);
            let stat = unpack_nca_selected(&path, &out, use_keys, &cancel, true, true)?;
            let name = if case.contains("meta") {
                "section0"
            } else {
                "romfs"
            };
            let actual = hashes(&out.join(name))?;
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            assert_eq!(actual, expected, "{case}");
            assert_eq!(stat.total(), expected.len());
            if name == "section0" {
                assert_eq!(
                    read_cnmt_from_nca_bytes(&raw, use_keys)?,
                    fs::read(folder.join("libhac/fixture.cnmt"))?
                );
            }
            if name == "section0" {
                let stage = temp.path().join(format!("{case}-meta-wrapper"));
                let parsed = crate::ops::cnmt::parse_cnmt_nca_file(
                    &path,
                    "fixture.cnmt.nca",
                    &stage,
                    &helper,
                    &root.join("synthetic.keys"),
                    &cancel,
                )?;
                assert_eq!(parsed.raw, fs::read(folder.join("libhac/fixture.cnmt"))?);
                assert!(
                    !stage.exists(),
                    "native CNMT must not create helper staging"
                );
                metadata_workflows += 1;
            } else if expected.contains_key("control.nacp") {
                let stage = temp.path().join(format!("{case}-control-wrapper"));
                crate::ops::cnmt::extract_control_romfs(
                    &path,
                    &stage,
                    &helper,
                    &root.join("synthetic.keys"),
                    &cancel,
                )?;
                assert_eq!(hashes(&stage)?, expected);
                control_workflows += 1;
            }
            // Verify corruption is detected for every source family, not
            // just when a parser happens to reject its magic.
            let mut cursor = Cursor::new(&raw);
            let h: &[u8; NCA_XTS_HEADER_SIZE] = raw[..NCA_XTS_HEADER_SIZE].try_into()?;
            let (info, _) =
                read_standalone_info(&mut cursor, 0, raw.len() as u64, h, use_keys, None)?;
            let section = &info.sections[0];
            let fs_header = &info.decrypted_header[0x400..0x600];
            let data_at = if fs_header[2] == 1 {
                u64::from_le_bytes(fs_header[0x40..0x48].try_into()?)
            } else {
                let n = u32::from_le_bytes(fs_header[0x14..0x18].try_into()?) as usize;
                let at = 0x18 + (n - 2) * 0x18;
                u64::from_le_bytes(fs_header[at..at + 8].try_into()?)
            };
            let mut damaged = raw.clone();
            damaged[(section.offset + data_at + 17) as usize] ^= 1;
            let bad = temp.path().join(format!("{case}-bad.nca"));
            fs::write(&bad, &damaged)?;
            let rejected = temp.path().join(format!("{case}-bad"));
            let error =
                unpack_nca_selected(&bad, &rejected, use_keys, &cancel, true, true).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{case}: {error:#}");
            assert!(!rejected.exists());
            assert_eq!(fs::read(&path)?, raw);
            count += expected.len();
            println!(
                "STAGE4214 {case} matched={} corruption_rejected=true",
                expected.len()
            );
        }
        assert_eq!(fs::read(&helper)?, b"inert reference; never executable");
        println!(
            "STAGE4214 total_files={count} metadata_wrappers={metadata_workflows} control_wrappers={control_workflows}"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac multi-section Program references"]
    fn stage4217_legacy_program_primary_companion_and_romfs_parity() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4211-libhac-native/fixtures");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("program_matrix.json"))?)?;
        assert_eq!(rows.len(), 4);
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let no_keys = KeySet::default();
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows {
            let case = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let path = root.join(case).join("input.nca");
            let original = fs::read(&path)?;
            assert_eq!(
                hex::encode(Sha256::digest(&original)),
                row["sha256"].as_str().context("hash missing")?
            );
            let use_keys = if case.starts_with("encrypted_") {
                &keys
            } else {
                &no_keys
            };
            let generic = temp.path().join(format!("{case}-generic"));
            let selected = temp.path().join(format!("{case}-selected"));
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            let stats = crate::ops::native_fs::unpack_nca(&path, &generic, use_keys, &cancel)?;
            assert_eq!(stats.total(), expected.len());
            let got = hashes(&generic)?;
            let mapped = expected
                .iter()
                .map(|(name, hash)| (name.replacen("section1/", "romfs/", 1), hash.clone()))
                .collect();
            assert_eq!(got, mapped);
            let stats = unpack_nca_selected(&path, &selected, use_keys, &cancel, true, true)?;
            let wanted: std::collections::BTreeMap<_, _> = expected
                .iter()
                .filter_map(|(name, hash)| {
                    if name.starts_with("section0/") {
                        Some((name.replacen("section0/", "exefs/", 1), hash.clone()))
                    } else if name.starts_with("section1/") {
                        Some((name.replacen("section1/", "romfs/", 1), hash.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(stats.total(), wanted.len());
            assert_eq!(hashes(&selected)?, wanted);
            let mut cursor = Cursor::new(&original);
            let header: &[u8; NCA_XTS_HEADER_SIZE] = original[..NCA_XTS_HEADER_SIZE].try_into()?;
            let (info, _) = read_standalone_info(
                &mut cursor,
                0,
                original.len() as u64,
                header,
                use_keys,
                None,
            )?;
            let companion = info
                .sections
                .iter()
                .find(|s| s.index == 2)
                .context("missing companion")?;
            let fs_header = &info.decrypted_header[0x800..0xa00];
            let data_offset = u64::from_le_bytes(fs_header[0x40..0x48].try_into()?);
            let mut corrupt = original.clone();
            corrupt[(companion.offset + data_offset + 17) as usize] ^= 1;
            let bad = temp.path().join(format!("{case}-bad.nca"));
            fs::write(&bad, &corrupt)?;
            let rejected = temp.path().join(format!("{case}-rejected"));
            let error =
                unpack_nca_selected(&bad, &rejected, use_keys, &cancel, true, true).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
            assert!(!rejected.exists());
            assert_eq!(fs::read(&path)?, original);
            println!(
                "STAGE4217 {case} generic={} selected={} unselected_companion_corruption_rejected=true",
                expected.len(),
                wanted.len()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac paired-storage synthetic references"]
    fn stage4222_libhac_clear_and_missing_base_overlay_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4219-pair-native/fixtures");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("matrix.json"))?)?;
        assert_eq!(rows.len(), 9);
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let folder = root.join(name);
            let base = folder.join("base.nca");
            let patch = folder.join("patch.nca");
            let base_bytes = fs::read(&base)?;
            let patch_bytes = fs::read(&patch)?;
            assert_eq!(
                hex::encode(Sha256::digest(&base_bytes)),
                row["base_sha256"].as_str().context("base hash missing")?
            );
            assert_eq!(
                hex::encode(Sha256::digest(&patch_bytes)),
                row["patch_sha256"].as_str().context("patch hash missing")?
            );
            let output = temp.path().join(name);
            let stats = crate::ops::native_fs::unpack_patched_nca(
                &patch, &base, &output, &keys, &cancel, true, false,
            )?;
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            assert_eq!(stats.romfs_files, expected.len(), "{name}");
            assert_eq!(hashes(&output.join("romfs"))?, expected, "{name}");
            // All overlay bytes are authenticated; damage the first physical
            // patch payload byte rather than merely the archive magic.
            let mut damaged = patch_bytes.clone();
            let mut reader = Cursor::new(&patch_bytes);
            let header: &[u8; NCA_XTS_HEADER_SIZE] =
                patch_bytes[..NCA_XTS_HEADER_SIZE].try_into()?;
            let (info, _) = read_pair_patch_info(
                &mut reader,
                0,
                patch_bytes.len() as u64,
                header,
                &keys,
                &cancel,
            )?;
            damaged[info.sections[0].offset as usize] ^= 1;
            let bad = temp.path().join(format!("{name}-bad.nca"));
            fs::write(&bad, damaged)?;
            let rejected = temp.path().join(format!("{name}-rejected"));
            let error = crate::ops::native_fs::unpack_patched_nca(
                &bad, &base, &rejected, &keys, &cancel, true, false,
            )
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{name}: {error:#}");
            assert!(!rejected.exists());
            assert_eq!(fs::read(&base)?, base_bytes);
            assert_eq!(fs::read(&patch)?, patch_bytes);
            println!(
                "STAGE4222 {name} files={} corruption_rejected=true",
                expected.len()
            );
        }
        // A true base-dependent overlay cannot silently substitute a
        // different section or the zero-length source.
        let missing = root.join("missing_base_full_clear/base.nca");
        let patch = root.join("both_clear_ctr_ex/patch.nca");
        let rejected = temp.path().join("missing-required-base");
        assert!(
            crate::ops::native_fs::unpack_patched_nca(
                &patch, &missing, &rejected, &keys, &cancel, true, false
            )
            .is_err()
        );
        assert!(!rejected.exists());
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac compressed and compound paired references"]
    fn stage4223_libhac_clear_compressed_and_compound_overlay_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4219-pair-native/fixtures");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("extended_matrix.json"))?)?;
        assert_eq!(rows.len(), 4);
        let keys = KeySet::default(); // All archives and tables are already clear.
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let compound = row["compound"].as_bool().context("missing compound flag")?;
            let folder = root.join(name);
            let base = folder.join("base.nca");
            let patch = folder.join("patch.nca");
            let base_bytes = fs::read(&base)?;
            let patch_bytes = fs::read(&patch)?;
            assert_eq!(
                hex::encode(Sha256::digest(&base_bytes)),
                row["base_sha256"].as_str().context("base hash missing")?
            );
            assert_eq!(
                hex::encode(Sha256::digest(&patch_bytes)),
                row["patch_sha256"].as_str().context("patch hash missing")?
            );
            let output = temp.path().join(name);
            let stats = crate::ops::native_fs::unpack_patched_nca(
                &patch, &base, &output, &keys, &cancel, true, compound,
            )?;
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            assert_eq!(stats.total(), expected.len(), "{name}");
            assert_eq!(
                hashes(&if compound {
                    output.clone()
                } else {
                    output.join("romfs")
                })?,
                expected,
                "{name}"
            );
            if compound {
                let only = temp.path().join(format!("{name}-exefs-only"));
                let stats = crate::ops::native_fs::unpack_patched_nca(
                    &patch, &base, &only, &keys, &cancel, false, true,
                )?;
                assert_eq!(stats.pfs0_files, 3);
                assert!(!only.join("romfs").exists());
                let exefs: std::collections::BTreeMap<_, _> = expected
                    .iter()
                    .filter(|(name, _)| name.starts_with("exefs/"))
                    .map(|(name, v)| (name.clone(), v.clone()))
                    .collect();
                assert_eq!(hashes(&only)?, exefs);
            }
            let mut reader = Cursor::new(&patch_bytes);
            let h: &[u8; NCA_XTS_HEADER_SIZE] = patch_bytes[..NCA_XTS_HEADER_SIZE].try_into()?;
            let (info, _) =
                read_pair_patch_info(&mut reader, 0, patch_bytes.len() as u64, h, &keys, &cancel)?;
            let overlay = info
                .sections
                .iter()
                .find(|s| s.encryption_type == 4)
                .context("missing overlay")?;
            let mut damaged = patch_bytes.clone();
            damaged[overlay.offset as usize] ^= 1;
            let bad = temp.path().join(format!("{name}-bad.nca"));
            fs::write(&bad, damaged)?;
            let rejected = temp.path().join(format!("{name}-rejected"));
            assert!(
                crate::ops::native_fs::unpack_patched_nca(
                    &bad, &base, &rejected, &keys, &cancel, true, false
                )
                .is_err()
            );
            assert!(!rejected.exists());
            assert_eq!(fs::read(&base)?, base_bytes);
            assert_eq!(fs::read(&patch)?, patch_bytes);
            println!(
                "STAGE4223 {name} files={} no_keys=true corruption_rejected=true",
                expected.len()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac NCA0 raw base paired references"]
    fn stage4226_libhac_nca0_raw_base_overlay_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4226-independence/fixtures");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("nca0_pairs.json"))?)?;
        assert_eq!(rows.len(), 6);
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let folder = root.join(name);
            let base = folder.join("base.nca");
            let patch = folder.join("patch.nca");
            let b = fs::read(&base)?;
            let p = fs::read(&patch)?;
            assert_eq!(
                hex::encode(Sha256::digest(&b)),
                row["base_sha256"].as_str().context("base hash missing")?
            );
            assert_eq!(
                hex::encode(Sha256::digest(&p)),
                row["patch_sha256"].as_str().context("patch hash missing")?
            );
            let output = temp.path().join(name);
            let stats = crate::ops::native_fs::unpack_patched_nca(
                &patch, &base, &output, &keys, &cancel, true, false,
            )?;
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            assert_eq!(stats.romfs_files, expected.len());
            assert_eq!(hashes(&output.join("romfs"))?, expected);
            // Corruption in the inherited base data cannot pass the
            // reconstructed IVFC, even with a valid local FS header.
            let mut damaged = b.clone();
            let pos = damaged.len() - 0x8000;
            damaged[pos] ^= 1;
            let bad = temp.path().join(format!("{name}-bad-base.nca"));
            fs::write(&bad, damaged)?;
            let rejected = temp.path().join(format!("{name}-rejected"));
            let error = crate::ops::native_fs::unpack_patched_nca(
                &patch, &bad, &rejected, &keys, &cancel, true, false,
            )
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{name}: {error:#}");
            assert!(!rejected.exists());
            assert_eq!(fs::read(&base)?, b);
            assert_eq!(fs::read(&patch)?, p);
            println!(
                "STAGE4226 {name} files={} inherited_corruption_rejected=true",
                expected.len()
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "independent synthetic RSA-OAEP and LibHac clear content references"]
    fn stage4227_synthetic_beta_rsa_metadata_control_romfs_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4226-independence/fixtures/rsa_beta");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let expected_key = fs::read(root.join("expected_body_key.bin"))?;
        let ciphertext = fs::read(root.join("ciphertext.bin"))?;
        assert_eq!(
            crate::ops::native_beta_rsa::decrypt_nca0_key_area(&ciphertext, &keys)?.as_slice(),
            expected_key
        );
        let mut bad = ciphertext.clone();
        bad[42] ^= 1;
        assert!(crate::ops::native_beta_rsa::decrypt_nca0_key_area(&bad, &keys).is_err());
        let mut missing = keys.clone();
        missing.prod.remove("beta_nca0_rsa_prime1");
        assert!(crate::ops::native_beta_rsa::decrypt_nca0_key_area(&ciphertext, &missing).is_err());
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("matrix.json"))?)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            let source = root.join(format!("{name}.nca"));
            let raw = fs::read(&source)?;
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                row["sha256"].as_str().context("hash missing")?
            );
            let out = temp.path().join(name);
            let stats = unpack_nca_selected(&source, &out, &keys, &cancel, true, true)?;
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            let section = if name.contains("meta") {
                "section0"
            } else {
                "romfs"
            };
            assert_eq!(hashes(&out.join(section))?, expected);
            assert_eq!(stats.total(), expected.len());
            if name.contains("meta") {
                let expected_hash = expected
                    .get("fixture.cnmt")
                    .context("fixture CNMT missing")?;
                let payload = read_cnmt_from_nca_bytes(&raw, &keys)?;
                assert_eq!(&hex::encode(Sha256::digest(payload)), expected_hash);
            } else if expected.contains_key("control.nacp") {
                let dest = temp.path().join(format!("{name}-control"));
                crate::ops::cnmt::extract_control_romfs(
                    &source,
                    &dest,
                    &temp.path().join("absent.exe"),
                    &root.join("synthetic.keys"),
                    &cancel,
                )?;
                assert_eq!(hashes(&dest)?, expected);
            }
            assert_eq!(fs::read(&source)?, raw);
            println!(
                "STAGE4227 {name} files={} synthetic_rsa=true",
                expected.len()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "independently extracted LibHac clear Type5/Type6 references"]
    fn stage4228_clear_skip_hash_storage_reference_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage4226-independence/fixtures");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("clear_skip_matrix.json"))?)?;
        assert_eq!(rows.len(), 8);
        let keys = KeySet::default();
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let folder = root.join(name);
            let out = temp.path().join(name);
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            let paired = row["paired"].as_bool().context("paired flag missing")?;
            let input = folder.join(if paired { "patch.nca" } else { "input.nca" });
            let raw = fs::read(&input)?;
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                row["sha256"].as_str().context("source hash missing")?
            );
            let stats = if paired {
                let base = folder.join("base.nca");
                assert_eq!(
                    hex::encode(Sha256::digest(fs::read(&base)?)),
                    row["base_sha256"].as_str().context("base hash missing")?
                );
                crate::ops::native_fs::unpack_patched_nca(
                    &input, &base, &out, &keys, &cancel, true, false,
                )?
            } else {
                unpack_nca_selected(&input, &out, &keys, &cancel, true, true)?
            };
            let section = if name.contains("meta") {
                "section0"
            } else {
                "romfs"
            };
            assert_eq!(stats.total(), expected.len());
            assert_eq!(hashes(&out.join(section))?, expected);
            if name.contains("meta") {
                assert_eq!(
                    read_cnmt_from_nca_bytes(&raw, &keys)?,
                    fs::read(folder.join("libhac/fixture.cnmt"))?
                );
            }
            let mut bad = raw.clone();
            let offset = u32::from_le_bytes(raw[0x240..0x244].try_into()?) as usize * 512;
            bad[offset] ^= 1;
            let corrupt = temp.path().join(format!("{name}-bad.nca"));
            fs::write(&corrupt, &bad)?;
            let rejected = temp.path().join(format!("{name}-rejected"));
            let error = if paired {
                crate::ops::native_fs::unpack_patched_nca(
                    &corrupt,
                    &folder.join("base.nca"),
                    &rejected,
                    &keys,
                    &cancel,
                    true,
                    false,
                )
                .unwrap_err()
            } else {
                unpack_nca_selected(&corrupt, &rejected, &keys, &cancel, true, true).unwrap_err()
            };
            assert!(crate::integrity::is_mismatch(&error), "{name}: {error:#}");
            assert!(!rejected.exists());
            assert_eq!(fs::read(&input)?, raw);
            println!(
                "STAGE4228 {name} files={} no_keys=true corrupted_rejected=true",
                expected.len()
            );
        }
        Ok(())
    }
    #[test]
    #[ignore = "independent LibHac completed overlay and mixed replacement references"]
    fn stage4233_standalone_complete_and_mixed_overlay_matrix() -> Result<()> {
        use crate::ops::{
            extract::{ExtractOptions, extract},
            native_fs::{unpack_nca, unpack_patched_nca_generic},
        };
        let qa = std::env::current_dir()?.join("_qa");
        let prior = qa.join("stage4219-pair-native/fixtures");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let keys = KeySet::load(&prior.join("synthetic.keys"), None)?;
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(prior.join("matrix.json"))?)?;
        let mut complete = 0;
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            if !name.starts_with("missing_base_full_") {
                continue;
            }
            let source = prior.join(name).join("patch.nca");
            let raw = fs::read(&source)?;
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            let out = temp.path().join(name);
            let stats = unpack_nca(&source, &out, &keys, &cancel)?;
            assert_eq!(stats.total(), expected.len());
            assert_eq!(hashes(&out.join("romfs"))?, expected);
            // Exercise the public extraction wrapper with a completely
            // absent executable; publish the verified tree, not raw NCA.
            let package = temp.path().join(format!("{name}.nsp"));
            crate::formats::pfs0::build_from_paths(
                &[("fixture.nca".into(), source.clone())],
                &package,
            )?;
            let prod = temp.path().join("synthetic.keys");
            fs::copy(prior.join("synthetic.keys"), &prod)?;
            let result = extract(
                &package,
                &temp.path().join(format!("{name}-wrapper")),
                &temp.path().join("work"),
                &temp.path().join("no-tool.exe"),
                &prod,
                &ExtractOptions::default(),
                &cancel,
                &mut |_| {},
                &mut |_| {},
            )?;
            assert_eq!(result.len(), 1);
            assert_eq!(hashes(&result[0].join("romfs"))?, expected);
            assert_eq!(fs::read(&source)?, raw);
            complete += 1;
            println!(
                "STAGE4233_COMPLETE {name} files={} wrapper=true",
                expected.len()
            );
        }
        assert_eq!(complete, 3);
        let needs_base = prior.join("both_clear_ctr_ex/patch.nca");
        let rejected = temp.path().join("missing-required-base");
        assert!(unpack_nca(&needs_base, &rejected, &keys, &cancel).is_err());
        assert!(!rejected.exists());
        let package = temp.path().join("needs-base.nsp");
        crate::formats::pfs0::build_from_paths(
            &[("missing.nca".into(), needs_base.clone())],
            &package,
        )?;
        let result = extract(
            &package,
            &temp.path().join("raw-preserved"),
            &temp.path().join("work"),
            &temp.path().join("no-tool.exe"),
            &temp.path().join("synthetic.keys"),
            &ExtractOptions::default(),
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(fs::read(&result[0])?, fs::read(needs_base)?);
        let root = qa.join("stage4233-native-only/fixtures");
        let keys = KeySet::load(&qa.join("stage560/multi_v2/synthetic.keys"), None)?;
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("mixed_verified.json"))?)?;
        assert_eq!(rows.len(), 3);
        for row in rows {
            let name = row["case"].as_str().context("case missing")?;
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let folder = root.join(name);
            let patch = folder.join("patch.nca");
            let base = folder.join("base.nca");
            let raw = fs::read(&patch)?;
            let original = fs::read(&base)?;
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                row["sha256"].as_str().context("hash missing")?
            );
            assert_eq!(
                hex::encode(Sha256::digest(&original)),
                row["base_sha256"].as_str().context("hash missing")?
            );
            let out = temp.path().join(name);
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            let stats = unpack_patched_nca_generic(&patch, &base, &out, &keys, &cancel)?;
            assert_eq!(stats.total(), expected.len());
            assert_eq!(hashes(&out)?, expected);
            // The Program patch API intentionally refuses ambiguous
            // multiple RomFS targets rather than selecting one silently.
            let strict = temp.path().join(format!("{name}-strict"));
            assert!(
                crate::ops::native_fs::unpack_patched_nca(
                    &patch, &base, &strict, &keys, &cancel, true, true
                )
                .is_err()
            );
            assert!(!strict.exists());
            let info = crate::formats::nca::read_extraction_header(&raw, &keys)?;
            let slot = info
                .sections
                .iter()
                .find(|s| s.index == 2)
                .context("replacement missing")?;
            let mut corrupted = raw.clone();
            corrupted[slot.offset as usize] ^= 1;
            let bad = temp.path().join(format!("{name}-corrupt.nca"));
            fs::write(&bad, corrupted)?;
            let error = unpack_patched_nca_generic(
                &bad,
                &base,
                &temp.path().join(format!("{name}-corrupt")),
                &keys,
                &cancel,
            )
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
            assert_eq!(fs::read(&patch)?, raw);
            assert_eq!(fs::read(&base)?, original);
            println!(
                "STAGE4233_MIXED {name} files={} corruption_rejected=true",
                expected.len()
            );
        }
        Ok(())
    }
    #[test]
    #[ignore = "independently extracted LibHac clear sparse maps and overlays"]
    fn stage4235_clear_sparse_maps_keep_independent_crypto() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage4233-native-only/fixtures/clear_sparse");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("matrix.json"))?)?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        assert_eq!(rows.len(), 4);
        for row in rows {
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let name = row["case"].as_str().context("case missing")?;
            let patch = qa.join(row["patch"].as_str().context("patch missing")?);
            let raw = fs::read(&patch)?;
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                row["sha256"].as_str().context("hash missing")?
            );
            let out = temp.path().join(name);
            let expected: std::collections::BTreeMap<String, String> =
                serde_json::from_value(row["files"].clone())?;
            let stats = if let Some(base) = row["base"].as_str() {
                let base = qa.join(base);
                assert_eq!(
                    hex::encode(Sha256::digest(fs::read(&base)?)),
                    row["base_sha256"].as_str().context("base hash missing")?
                );
                crate::ops::native_fs::unpack_patched_nca(
                    &patch, &base, &out, &keys, &cancel, true, true,
                )?
            } else {
                crate::ops::native_fs::unpack_nca(&patch, &out, &keys, &cancel)?
            };
            assert_eq!(stats.total(), expected.len());
            // Native selected Program uses exefs; generic standalone
            // also classifies the primary PFS as ExeFS, not section0.
            let expected = expected
                .into_iter()
                .map(|(k, v)| {
                    (
                        if k.starts_with("section0/") {
                            k.replacen("section0/", "exefs/", 1)
                        } else {
                            k
                        },
                        v,
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>();
            assert_eq!(hashes(&out)?, expected);
            if raw[0x200..0x203] == *b"NCA" {
                let phys = u64::from_le_bytes(raw[0x568..0x570].try_into()?) as usize;
                let map = u64::from_le_bytes(raw[0x548..0x550].try_into()?) as usize;
                let mut damaged = raw.clone();
                damaged[phys + map] ^= 1;
                let bad = temp.path().join(format!("{name}-bad.nca"));
                fs::write(&bad, damaged)?;
                let rejected = temp.path().join(format!("{name}-rejected"));
                let result = if let Some(base) = row["base"].as_str() {
                    crate::ops::native_fs::unpack_patched_nca(
                        &bad,
                        &qa.join(base),
                        &rejected,
                        &keys,
                        &cancel,
                        true,
                        true,
                    )
                } else {
                    crate::ops::native_fs::unpack_nca(&bad, &rejected, &keys, &cancel)
                };
                assert!(result.is_err());
                assert!(!rejected.exists());
            }
            assert_eq!(fs::read(&patch)?, raw);
            println!("STAGE4235 {name} files={} exact=true", expected.len());
        }
        Ok(())
    }
}
