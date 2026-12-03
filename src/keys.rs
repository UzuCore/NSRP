use crate::{
    atomic_file::{self, SourceStamp, write_atomic},
    formats::pfs0::Pfs0Index,
};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, Default)]
pub struct KeySet {
    pub prod: HashMap<String, Vec<u8>>,
    pub title: HashMap<String, Vec<u8>>,
}

impl KeySet {
    pub fn load(prod_path: &Path, title_path: Option<&Path>) -> Result<Self> {
        let prod = parse_key_file(prod_path, false)?;
        let title = match title_path.filter(|p| p.is_file()) {
            // The tolerant title parser already accepts the historical
            // 17-byte+zero variant. Merely opening keys must be read-only.
            Some(path) => parse_key_file(path, true)?,
            None => HashMap::new(),
        };
        Ok(Self { prod, title })
    }

    /// Use the optional title-key DB alongside prod.keys without copying
    /// or rewriting either file. Native readers can avoid external hactool
    /// for title-rights-managed NCA metadata when these keys are available.
    pub fn load_with_local_title_keys(prod_path: &Path) -> Result<Self> {
        let nearby = prod_path
            .parent()
            .map(|directory| directory.join("title.keys"));
        Self::load(prod_path, nearby.as_deref())
    }

    pub fn prod_key(&self, name: &str) -> Option<&[u8]> {
        self.prod.get(&name.to_ascii_lowercase()).map(Vec::as_slice)
    }

    pub fn title_key(&self, rights_id: &[u8; 16]) -> Option<&[u8]> {
        let full = hex::encode_upper(rights_id);
        let tid = &full[..16];
        let trimmed = full.trim_end_matches('0');
        let trimmed16 = &trimmed[..trimmed.len().min(16)];
        [full.as_str(), tid, trimmed16]
            .into_iter()
            .find_map(|k| self.title.get(k).map(Vec::as_slice))
    }

    pub fn add_ticket_keys_from_nsp(&mut self, path: &Path) -> Result<usize> {
        let file = crate::atomic_file::open_stable_input(path)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
        let mut reader = BufReader::new(file);
        let index = Pfs0Index::parse_reader(&mut reader, 0, stamp.length)?;
        let count = self.add_ticket_keys_from_index(&mut reader, &index, None)?;
        crate::atomic_file::check_stable_input(path, reader.get_ref(), &stamp)?;
        Ok(count)
    }

    /// Read tickets using the already validated package index and stable
    /// handle. Only the fixed title-key prefix is needed by add_ticket_data;
    /// do not reread the index or allocate a whole ticket for each entry.
    pub(crate) fn add_ticket_keys_from_index<R: Read + Seek>(
        &mut self,
        reader: &mut R,
        index: &Pfs0Index,
        cancel: Option<&AtomicBool>,
    ) -> Result<usize> {
        self.add_ticket_keys_from_regions(
            reader,
            index.data_start,
            index
                .entries
                .iter()
                .map(|entry| (entry.name.as_str(), entry.offset, entry.size)),
            cancel,
        )
    }

    /// Shared bounded ticket inventory reader. The caller supplies regions
    /// relative to a validated container base, or absolute regions at zero.
    /// Count all inspected ticket candidates, including unusable tickets.
    pub(crate) fn add_ticket_keys_from_regions<'a, R: Read + Seek>(
        &mut self,
        reader: &mut R,
        base: u64,
        entries: impl IntoIterator<Item = (&'a str, u64, u64)>,
        cancel: Option<&AtomicBool>,
    ) -> Result<usize> {
        let mut count = 0usize;
        let mut prefix = [0u8; 0x190];
        for (name, relative, size) in entries {
            anyhow::ensure!(
                !cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)),
                "operation cancelled"
            );
            if !crate::formats::name::ends_with_ascii_case(name, ".tik") || size > 1024 * 1024 {
                continue;
            }
            let offset = base
                .checked_add(relative)
                .context("Ticket offset overflow")?;
            offset.checked_add(size).context("Ticket extent overflow")?;
            count += 1;
            let size = size.min(prefix.len() as u64) as usize;
            reader.seek(SeekFrom::Start(offset))?;
            reader.read_exact(&mut prefix[..size])?;
            anyhow::ensure!(
                !cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)),
                "operation cancelled"
            );
            self.add_ticket_data(name, &prefix[..size]);
        }
        anyhow::ensure!(
            !cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)),
            "operation cancelled"
        );
        Ok(count)
    }

    pub fn add_ticket_data(&mut self, name: &str, data: &[u8]) -> bool {
        let stem = name.rsplit_once('.').map(|p| p.0).unwrap_or(name);
        if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) || data.len() < 0x190 {
            return false;
        }
        let key = data[0x180..0x190].to_vec();
        if key.iter().all(|&b| b == 0) {
            return false;
        }
        let full = stem.to_ascii_uppercase();
        let tid = full[..16].to_owned();
        self.title.entry(full).or_insert_with(|| key.clone());
        self.title.entry(tid.clone()).or_insert_with(|| key.clone());
        self.title
            .entry(format!("{tid}0000000000000000"))
            .or_insert(key);
        true
    }
}

#[cfg(test)]
mod ticket_region_tests {
    use super::*;

    #[test]
    fn stage11029_bounded_ticket_regions_preserve_first_key_and_validate_offsets() -> Result<()> {
        use std::io::Cursor;
        const NAME: &str = "01000000000000000000000000000001.TIK";
        let mut bytes = vec![0u8; 32 + 3 * 0x190];
        bytes[32 + 0x180..32 + 0x190].fill(0x11);
        bytes[32 + 0x190 + 0x180..32 + 2 * 0x190].fill(0x22);
        let mut reader = Cursor::new(bytes);
        let mut keys = KeySet::default();
        let count = keys.add_ticket_keys_from_regions(
            &mut reader,
            32,
            [
                ("skip.bin", u64::MAX, 32),
                (NAME, 0, 0x190),
                (NAME, 0x190, 0x190),
                ("01000000000000010000000000000001.tik", 2 * 0x190, 0x190),
                (NAME, u64::MAX, 2 * 1024 * 1024),
                ("short.tik", 0, 16),
            ],
            None,
        )?;
        assert_eq!(count, 4);
        assert_eq!(keys.title.len(), 3);
        assert_eq!(keys.title.get("0100000000000000").unwrap(), &[0x11; 16]);
        assert!(
            keys.add_ticket_keys_from_regions(&mut reader, u64::MAX, [(NAME, 1, 0x190)], None)
                .is_err()
        );
        assert!(
            keys.add_ticket_keys_from_regions(&mut reader, 0, [(NAME, u64::MAX - 1, 0x190)], None)
                .is_err()
        );
        assert!(
            keys.add_ticket_keys_from_regions(&mut reader, 32, [(NAME, 3 * 0x190, 0x190)], None)
                .is_err()
        );
        let cancel = AtomicBool::new(true);
        assert!(
            keys.add_ticket_keys_from_regions(&mut reader, 0, [(NAME, 0, 0x190)], Some(&cancel))
                .is_err()
        );
        assert!(
            keys.add_ticket_keys_from_regions(&mut reader, 0, std::iter::empty(), Some(&cancel))
                .is_err()
        );
        Ok(())
    }
}

pub fn parse_key_file(path: &Path, uppercase_names: bool) -> Result<HashMap<String, Vec<u8>>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("키 파일 읽기 실패: {}", path.display()))?;
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        let bytes = if uppercase_names {
            if !matches!(name.len(), 16 | 32) || !name.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                continue;
            }
            let Some(bytes) = decode_title_key_value(value) else {
                continue;
            };
            bytes
        } else {
            if value.len() % 2 != 0 {
                continue;
            }
            let Ok(bytes) = hex::decode(value) else {
                continue;
            };
            bytes
        };
        let key = if uppercase_names {
            name.to_ascii_uppercase()
        } else {
            name.to_ascii_lowercase()
        };
        out.insert(key, bytes);
    }
    Ok(out)
}

fn decode_title_key_value(value: &str) -> Option<Vec<u8>> {
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    match value.len() {
        32 => hex::decode(value).ok(),
        // 구 Python판에서 ticket 필드를 한 바이트 길게 읽어 17-byte title key를
        // title.keys에 남긴 사례를 호환한다. 끝의 padding 00일 때만 안전하게 복구한다.
        34 if value.ends_with("00") => hex::decode(&value[..32]).ok(),
        _ => None,
    }
}

/// 외부 hactool/hactoolnet에 넘기기 전에 legacy `title.keys`를 정리한다.
/// 17-byte + trailing 00 오염은 16-byte로 복구하고, 그 외 잘못된 assignment는 제거한다.
pub fn sanitize_title_keys_file(path: &Path) -> Result<usize> {
    if !path.is_file() {
        return Ok(0);
    }
    let original = fs::read_to_string(path)
        .with_context(|| format!("title.keys 읽기 실패: {}", path.display()))?;
    let mut changed = 0usize;
    let mut output = String::new();
    for raw in original.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            output.push_str(raw);
            output.push('\n');
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            changed += 1;
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if !matches!(name.len(), 16 | 32) || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            changed += 1;
            continue;
        }
        let Some(bytes) = decode_title_key_value(value) else {
            changed += 1;
            continue;
        };
        let canonical = hex::encode_upper(bytes);
        if value.len() != 32 || !value.eq_ignore_ascii_case(&canonical) {
            changed += 1;
        }
        output.push_str(&format!("{} = {}\n", name.to_ascii_uppercase(), canonical));
    }
    if changed > 0 {
        write_atomic(path, output.as_bytes())
            .with_context(|| format!("title.keys 정리 실패: {}", path.display()))?;
    }
    Ok(changed)
}

/// NSP 내부 ticket의 title key를 영구 `title.keys` DB에 병합한다.
/// Python판 압축 경로처럼 full rights-id, 16자리 title-id alias,
/// title-id + 16 zero alias를 함께 기록한다.
pub fn merge_ticket_keys_from_nsp_file(nsp: &Path, title_keys_path: &Path) -> Result<usize> {
    // Parse and read every ticket from the same stable source. The title
    // database must never alias the source archive, even via a hard link.
    atomic_file::ensure_distinct_output([nsp], title_keys_path)?;
    let file = atomic_file::open_stable_input(nsp)?;
    let stamp = SourceStamp::capture(&file)?;
    let mut reader = BufReader::new(file);
    let index = Pfs0Index::parse_reader(&mut reader, 0, stamp.length)?;
    let _ = sanitize_title_keys_file(title_keys_path)?;
    let mut existing = if title_keys_path.is_file() {
        parse_key_file(title_keys_path, true).with_context(|| {
            format!(
                "기존 title.keys를 해석하지 못해 자동 병합을 중단합니다: {}",
                title_keys_path.display()
            )
        })?
    } else {
        HashMap::new()
    };
    let mut new_ticket_count = 0usize;
    for entry in &index.entries {
        if !entry.name.to_ascii_lowercase().ends_with(".tik") || entry.size > 1024 * 1024 {
            continue;
        }
        let stem = entry
            .name
            .rsplit_once('.')
            .map(|pair| pair.0)
            .unwrap_or(&entry.name);
        if stem.len() != 32 || !stem.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        if entry.size < 0x190 {
            continue;
        }
        let offset = index
            .data_start
            .checked_add(entry.offset)
            .and_then(|start| start.checked_add(0x180))
            .context("Ticket key offset overflow")?;
        reader.seek(SeekFrom::Start(offset))?;
        let mut key = [0u8; 16];
        reader.read_exact(&mut key)?;
        let title_key = key.to_vec();
        if title_key.iter().all(|&byte| byte == 0) {
            continue;
        }
        let full = stem.to_ascii_uppercase();
        let tid = full[..16].to_owned();
        if !existing.contains_key(&full) {
            new_ticket_count += 1;
        }
        existing.entry(full).or_insert_with(|| title_key.clone());
        existing
            .entry(tid.clone())
            .or_insert_with(|| title_key.clone());
        existing
            .entry(format!("{tid}0000000000000000"))
            .or_insert(title_key);
    }
    atomic_file::check_stable_input(nsp, reader.get_ref(), &stamp)?;
    if new_ticket_count == 0 {
        return Ok(0);
    }
    if let Some(parent) = title_keys_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let sorted = existing.into_iter().collect::<BTreeMap<_, _>>();
    let mut text = String::new();
    for (key_id, key) in sorted {
        if matches!(key_id.len(), 16 | 32) && key.len() == 16 {
            text.push_str(&format!("{key_id} = {}\n", hex::encode_upper(key)));
        }
    }
    atomic_file::write_atomic_checked(title_keys_path, text.as_bytes(), || {
        atomic_file::check_stable_input(nsp, reader.get_ref(), &stamp)?;
        atomic_file::ensure_distinct_output([nsp], title_keys_path)
    })
    .with_context(|| format!("title.keys 저장 실패: {}", title_keys_path.display()))?;
    Ok(new_ticket_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::pfs0::build_from_paths;

    #[test]
    fn persists_ticket_key_aliases() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let rights_id = "01001234567890000000000000000001";
        let ticket = temp.path().join("ticket.bin");
        let mut ticket_data = vec![0u8; 0x200];
        ticket_data[0x180..0x190].copy_from_slice(&[0xA5; 16]);
        fs::write(&ticket, ticket_data)?;
        let nsp = temp.path().join("sample.nsp");
        build_from_paths(&[(format!("{rights_id}.tik"), ticket)], &nsp)?;
        let database = temp.path().join("title.keys");
        assert_eq!(merge_ticket_keys_from_nsp_file(&nsp, &database)?, 1);
        let parsed = parse_key_file(&database, true)?;
        assert_eq!(
            parsed.get(rights_id).map(Vec::as_slice),
            Some(&[0xA5; 16][..])
        );
        assert_eq!(
            parsed.get("0100123456789000").map(Vec::as_slice),
            Some(&[0xA5; 16][..])
        );
        assert_eq!(merge_ticket_keys_from_nsp_file(&nsp, &database)?, 0);
        Ok(())
    }

    #[test]
    fn stage10503_persistent_ticket_import_rejects_alias_and_preserves_database() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ticket = dir.path().join("ticket.bin");
        let mut bytes = vec![0u8; 1024 * 1024];
        bytes[0x180..0x190].fill(0x6a);
        fs::write(&ticket, &bytes)?;
        let source = dir.path().join("source.nsp");
        let rights = "01001234567890000000000000000001";
        build_from_paths(&[(format!("{rights}.tik"), ticket)], &source)?;
        let previous = fs::read(&source)?;
        assert!(merge_ticket_keys_from_nsp_file(&source, &source).is_err());
        let alias = dir.path().join("alias.keys");
        fs::hard_link(&source, &alias)?;
        assert!(merge_ticket_keys_from_nsp_file(&source, &alias).is_err());
        assert_eq!(fs::read(&alias)?, previous);
        let database = dir.path().join("title.keys");
        let invalid = dir.path().join("bad.nsp");
        fs::write(&invalid, b"not a package")?;
        fs::write(&database, b"invalid legacy text\n")?;
        assert!(merge_ticket_keys_from_nsp_file(&invalid, &database).is_err());
        assert_eq!(fs::read(&database)?, b"invalid legacy text\n");
        assert_eq!(merge_ticket_keys_from_nsp_file(&source, &database)?, 1);
        assert_eq!(
            parse_key_file(&database, true)?
                .get(rights)
                .map(Vec::as_slice),
            Some(&[0x6a; 16][..])
        );
        assert_eq!(merge_ticket_keys_from_nsp_file(&source, &database)?, 0);
        assert_eq!(fs::read(&source)?, previous);
        Ok(())
    }

    #[test]
    fn stage6540_ticket_prefix_reader_preserves_counts_and_key_precedence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let ticket = temp.path().join("ticket");
        let short = temp.path().join("short");
        let over = temp.path().join("over");
        let mut data = vec![0u8; 1024 * 1024];
        data[0x180..0x190].copy_from_slice(&[0xA5; 16]);
        fs::write(&ticket, &data)?;
        fs::write(&short, &data[..0x18f])?;
        fs::write(&over, vec![0u8; 1024 * 1024 + 1])?;
        let path = temp.path().join("test.nsp");
        crate::formats::pfs0::build_from_paths(
            &[
                ("01000000000000000000000000000000.tik".into(), ticket),
                ("02000000000000000000000000000000.TIK".into(), short),
                ("03000000000000000000000000000000.tik".into(), over),
            ],
            &path,
        )?;
        let before = fs::read(&path)?;
        let mut keys = KeySet::default();
        keys.title
            .insert("01000000000000000000000000000000".into(), vec![0x77; 16]);
        assert_eq!(keys.add_ticket_keys_from_nsp(&path)?, 2);
        assert_eq!(
            keys.title
                .get("01000000000000000000000000000000")
                .map(Vec::as_slice),
            Some(&[0x77; 16][..])
        );
        assert_eq!(
            keys.title.get("0100000000000000").map(Vec::as_slice),
            Some(&[0xA5; 16][..])
        );
        assert!(!keys.title.contains_key("0200000000000000"));
        assert!(!keys.title.contains_key("0300000000000000"));
        let mut reader = std::io::Cursor::new(&before);
        let index = Pfs0Index::parse_reader(&mut reader, 0, before.len() as u64)?;
        let cancel = AtomicBool::new(true);
        let mut canceled = KeySet::default();
        assert!(
            canceled
                .add_ticket_keys_from_index(&mut reader, &index, Some(&cancel))
                .is_err()
        );
        assert!(canceled.title.is_empty());
        assert_eq!(fs::read(path)?, before);
        Ok(())
    }

    #[test]
    fn repairs_legacy_17_byte_title_key() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("title.keys");
        fs::write(
            &path,
            "010070100F782000 = 77605ad2ee6ef83c3f72e2599dac5e5600\n",
        )?;
        let parsed = parse_key_file(&path, true)?;
        assert_eq!(
            parsed.get("010070100F782000").map(Vec::as_slice),
            Some(&hex::decode("77605ad2ee6ef83c3f72e2599dac5e56")?[..])
        );
        assert_eq!(sanitize_title_keys_file(&path)?, 1);
        let text = fs::read_to_string(&path)?;
        assert!(text.contains("77605AD2EE6EF83C3F72E2599DAC5E56"));
        assert!(!text.contains("5E5600"));
        Ok(())
    }

    #[test]
    fn keyset_load_preserves_legacy_title_database() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let prod = temp.path().join("prod.keys");
        fs::write(&prod, "")?;
        let title = temp.path().join("title.keys");
        fs::write(
            &title,
            "010070100F782000 = 77605ad2ee6ef83c3f72e2599dac5e5600\ninvalid = xyz\n",
        )?;
        let original = fs::read(&title)?;
        let keys = KeySet::load_with_local_title_keys(&prod)?;
        assert_eq!(
            keys.title.get("010070100F782000").map(Vec::as_slice),
            Some(&hex::decode("77605ad2ee6ef83c3f72e2599dac5e56")?[..])
        );
        assert_eq!(fs::read(&title)?, original, "key loading must not rewrite");
        let other = KeySet::load(&prod, Some(&title))?;
        assert_eq!(other.title, keys.title);
        fs::remove_file(&title)?;
        assert!(KeySet::load_with_local_title_keys(&prod)?.title.is_empty());
        Ok(())
    }
}
