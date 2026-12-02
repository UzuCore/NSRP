//! On-demand BKTR virtual section reader for base/update NCA pairs.
//!
//! The indirect tree maps each virtual byte either to a base-section offset
//! or to an encrypted patch-section offset. The patch encryption tree then
//! selects the appropriate AES-CTR-EX generation for physical update bytes.
//! Unsupported layouts are rejected so the LibHac fallback remains safe.

use crate::formats::{
    bktr::{
        BktrRelocationEntry, BktrRelocationTable, BktrSectionInfo, aes_ctr_ex_counter,
        collect_from_reader, collect_relocations_from_reader, verify_patch_metadata_integrity,
    },
    nca::NcaSection,
};
use crate::{
    atomic_file::{SourceStamp, open_stable_input},
    ops::{native_meta::XtsSectionState, native_sparse::SparseMap},
};
use aes::Aes128;
use anyhow::{Result, bail, ensure};
use cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use ctr::Ctr128BE;
use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

type CachedCtr = Ctr128BE<Aes128>;

// A BKTR crypto generation usually persists across many consecutive
// storage reads. Keep that schedule and cursor directly accessible and
// store the other generations together, not in two independent maps.
// A worker owns this cache; no synchronization or cross-reader reuse.
struct PatchCipherState {
    generation: u32,
    cipher: CachedCtr,
    at: Option<u64>,
}

#[derive(Default)]
struct PatchCipherCache {
    hot: Option<PatchCipherState>,
    inactive: HashMap<u32, PatchCipherState>,
    #[cfg(test)]
    cold_lookups: usize,
}

impl PatchCipherCache {
    fn apply(
        &mut self,
        key: &[u8; 16],
        secure: u32,
        generation: u32,
        absolute: u64,
        bytes: &mut [u8],
    ) -> io::Result<()> {
        let end = absolute
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("BKTR cipher position overflow"))?;
        if self
            .hot
            .as_ref()
            .is_none_or(|state| state.generation != generation)
        {
            #[cfg(test)]
            {
                self.cold_lookups += 1;
            }
            let state = match self.inactive.remove(&generation) {
                Some(state) => state,
                None => {
                    // A hostile index cannot force unbounded key schedules.
                    // One hot state plus at most 63 inactive states.
                    if self.inactive.len() >= 63 {
                        self.inactive.clear();
                    }
                    let counter = aes_ctr_ex_counter(secure, generation);
                    PatchCipherState {
                        generation,
                        cipher: make_ctr(key, &counter)
                            .map_err(|error| io::Error::other(error.to_string()))?,
                        at: None,
                    }
                }
            };
            if let Some(old) = self.hot.replace(state) {
                self.inactive.insert(old.generation, old);
            }
        }
        let state = self
            .hot
            .as_mut()
            .ok_or_else(|| io::Error::other("BKTR cipher unavailable"))?;
        if state.at != Some(absolute) {
            state.cipher.seek(absolute);
        }
        state.cipher.apply_keystream(bytes);
        state.at = Some(end);
        Ok(())
    }
}

/// Sequential filesystem reads usually remain in the current mapping or
/// move to its immediate successor. Random/backward seeks still use the
/// validated sorted table. Hints are local to each reader/worker.
pub(crate) fn span_index<T>(
    entries: &[T],
    position: u64,
    limit: u64,
    hint: &mut usize,
    offset: impl Fn(&T) -> u64,
) -> io::Result<usize> {
    if position >= limit {
        return Err(io::Error::other("Storage position exceeds mapping bounds"));
    }
    for i in [*hint, hint.saturating_add(1)] {
        if let Some(entry) = entries.get(i)
            && offset(entry) <= position
            && position < entries.get(i + 1).map_or(limit, &offset)
        {
            *hint = i;
            return Ok(i);
        }
    }
    let i = entries
        .partition_point(|entry| offset(entry) <= position)
        .checked_sub(1)
        .ok_or_else(|| io::Error::other("Storage read before first mapping"))?;
    *hint = i;
    Ok(i)
}

/// Validate every original record before removing redundant boundaries.
/// Adjacent records can share a read only when both their virtual and source
/// ranges are contiguous in the same storage. Crypto and sparse boundaries
/// remain independent and are still enforced by the read path.
fn validate_and_compact_relocations(
    relocation: &mut BktrRelocationTable,
    base_size: u64,
    patch_size: u64,
) -> Result<()> {
    ensure!(
        relocation.virtual_size > 0
            && relocation.entries.first().map(|entry| entry.virtual_offset) == Some(0),
        "BKTR overlay has no complete mapping"
    );
    for (i, entry) in relocation.entries.iter().enumerate() {
        let end = relocation
            .entries
            .get(i + 1)
            .map_or(relocation.virtual_size, |next| next.virtual_offset);
        let length = end
            .checked_sub(entry.virtual_offset)
            .filter(|&length| length > 0)
            .ok_or_else(|| anyhow::anyhow!("BKTR relocation entries not increasing"))?;
        let limit = if entry.from_patch {
            patch_size
        } else {
            base_size
        };
        // A missing base has length zero. Never turn its references into
        // holes, or let compaction hide an out-of-bounds original record.
        ensure!(
            end <= relocation.virtual_size
                && entry
                    .source_offset
                    .checked_add(length)
                    .is_some_and(|end| end <= limit),
            "BKTR relocation region exceeds its source"
        );
    }
    let original_count = relocation.entries.len();
    relocation.entries.dedup_by(|next, previous| {
        next.from_patch == previous.from_patch
            && previous
                .source_offset
                .checked_add(next.virtual_offset - previous.virtual_offset)
                == Some(next.source_offset)
    });
    if relocation.entries.len() != original_count {
        // The immutable table is shared by all extraction workers. Release
        // the removed records once here, rather than retaining peak storage.
        relocation.entries.shrink_to_fit();
    }
    Ok(())
}
// Measured with real compressed BKTR reads: 256 KiB avoids excessive
// read-ahead for short mapped spans, and 2 handles x 4 workers use ~2 MiB
// instead of the former ~8 MiB of physical reader buffers.
const READ_BUFFER: usize = 256 * 1024;

fn read_buffer_capacity() -> usize {
    // Benchmark-only override for independent source I/O A/B. Unknown
    // values always fall back to the verified production default.
    std::env::var("NSRP_BKTR_BENCH_READ_KIB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&size| matches!(size, 64 | 128 | 256 | 1024))
        .map_or(READ_BUFFER, |kib| kib * 1024)
}

pub(crate) struct BktrVirtualReader {
    base: BufReader<File>,
    patch: BufReader<File>,
    base_section: NcaSection,
    patch_section: NcaSection,
    base_key: Option<[u8; 16]>,
    base_stamp: SourceStamp,
    patch_stamp: SourceStamp,
    patch_key: [u8; 16],
    relocation: Arc<BktrRelocationTable>,
    crypto: Arc<BktrSectionInfo>,
    position: u64,
    relocation_hint: usize,
    crypto_hint: usize,
    sparse_hint: usize,
    base_xts_key: Option<[u8; 32]>,
    base_xts_origin: Option<u64>,
    base_sparse: Option<Arc<SparseMap>>,
    base_xts: Option<Box<XtsSectionState>>,
    base_cipher: Option<CachedCtr>,
    base_cipher_at: Option<u64>,
    patch_ciphers: PatchCipherCache,
    base_reader_at: Option<u64>,
    patch_reader_at: Option<u64>,
    always_seek: bool,
    profile: Option<BktrReaderProfile>,
}

/// Validated BKTR mappings are immutable. Worker handles can share them
/// without re-reading, decrypting and parsing both BucketTree indexes.
pub(crate) struct BktrReaderTemplate {
    base_path: PathBuf,
    patch_path: PathBuf,
    base_stamp: SourceStamp,
    patch_stamp: SourceStamp,
    base_section: NcaSection,
    patch_section: NcaSection,
    base_key: Option<[u8; 16]>,
    base_xts_key: Option<[u8; 32]>,
    base_xts_origin: Option<u64>,
    base_sparse: Option<Arc<SparseMap>>,
    patch_key: [u8; 16],
    relocation: Arc<BktrRelocationTable>,
    crypto: Arc<BktrSectionInfo>,
}

#[derive(Default)]
struct BktrReaderProfile {
    open: Duration,
    base_io: Duration,
    patch_io: Duration,
    aes: Duration,
    bytes: u64,
    reads: u64,
}

impl Drop for BktrVirtualReader {
    fn drop(&mut self) {
        if let Some(p) = &self.profile {
            eprintln!(
                "STAGE14_BKTR_AES_PROFILE open_ms={} base_io_ms={} patch_io_ms={} aes_ms={} bytes={} reads={}",
                p.open.as_millis(),
                p.base_io.as_millis(),
                p.patch_io.as_millis(),
                p.aes.as_millis(),
                p.bytes,
                p.reads
            );
        }
    }
}

impl BktrVirtualReader {
    /// Common initializer for the primary reader and every worker handle.
    /// Index parsing/validation happens only in open; all readers reuse
    /// the exact same mapping but own independent file cursors and CTR state.
    #[allow(clippy::too_many_arguments)]
    fn from_validated_parts(
        base: File,
        patch: File,
        base_stamp: SourceStamp,
        patch_stamp: SourceStamp,
        base_section: NcaSection,
        patch_section: NcaSection,
        base_key: Option<[u8; 16]>,
        base_xts_key: Option<[u8; 32]>,
        base_xts_origin: Option<u64>,
        base_sparse: Option<Arc<SparseMap>>,
        patch_key: [u8; 16],
        relocation: Arc<BktrRelocationTable>,
        crypto: Arc<BktrSectionInfo>,
        started: Instant,
    ) -> Result<Self> {
        let base_cipher = base_key
            .map(|key| make_ctr(&key, &base_section.counter))
            .transpose()?;
        ensure!(
            SourceStamp::capture(&base)? == base_stamp
                && SourceStamp::capture(&patch)? == patch_stamp,
            "BKTR source changed during reader initialization"
        );
        Ok(Self {
            base: BufReader::with_capacity(read_buffer_capacity(), base),
            patch: BufReader::with_capacity(read_buffer_capacity(), patch),
            base_section,
            patch_section,
            base_key,
            base_stamp,
            patch_stamp,
            patch_key,
            relocation,
            crypto,
            position: 0,
            relocation_hint: 0,
            crypto_hint: 0,
            sparse_hint: 0,
            base_xts_key,
            base_xts_origin,
            base_sparse,
            base_xts: base_xts_key
                .as_ref()
                .map(XtsSectionState::new)
                .transpose()?
                .map(Box::new),
            base_cipher,
            base_cipher_at: None,
            patch_ciphers: PatchCipherCache::default(),
            base_reader_at: None,
            patch_reader_at: None,
            always_seek: std::env::var("NSRP_BKTR_BENCH_IO_CURSOR").ok().as_deref()
                == Some("always"),
            profile: std::env::var_os("NSRP_STAGE14_PROFILE").map(|_| BktrReaderProfile {
                open: started.elapsed(),
                ..Default::default()
            }),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        base_path: &Path,
        patch_path: &Path,
        base_section: &NcaSection,
        patch_section: &NcaSection,
        patch_fs_header: &[u8],
        base_key: Option<[u8; 16]>,
        patch_key: [u8; 16],
    ) -> Result<Self> {
        Self::open_with_base_crypto(
            base_path,
            patch_path,
            base_section,
            patch_section,
            patch_fs_header,
            base_key,
            None,
            None,
            patch_key,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with_base_crypto(
        base_path: &Path,
        patch_path: &Path,
        base_section: &NcaSection,
        patch_section: &NcaSection,
        patch_fs_header: &[u8],
        base_key: Option<[u8; 16]>,
        base_xts_key: Option<[u8; 32]>,
        base_sparse: Option<Arc<SparseMap>>,
        patch_key: [u8; 16],
    ) -> Result<Self> {
        Self::open_with_storage(
            base_path,
            patch_path,
            base_section,
            patch_section,
            patch_fs_header,
            base_key,
            base_xts_key,
            base_sparse,
            patch_key,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with_storage(
        base_path: &Path,
        patch_path: &Path,
        base_section: &NcaSection,
        patch_section: &NcaSection,
        patch_fs_header: &[u8],
        base_key: Option<[u8; 16]>,
        base_xts_key: Option<[u8; 32]>,
        base_sparse: Option<Arc<SparseMap>>,
        patch_key: [u8; 16],
        patch_clear: bool,
        base_xts_origin: Option<u64>,
    ) -> Result<Self> {
        let started = Instant::now();
        let plain = patch_section.encryption_type == 1
            && crate::formats::bktr::plain_indirect_extent(patch_fs_header, patch_section.size)
                .is_some();
        let skip = patch_section.encryption_type == 6
            && crate::formats::bktr::supports_skip_hash_indirect(
                patch_fs_header,
                patch_section.size,
            );
        ensure!(
            (matches!(base_section.encryption_type, 1 | 3) && base_xts_key.is_none()
                || base_section.encryption_type == 2
                    && base_xts_key.is_some()
                    && base_key.is_none()
                    && base_sparse.is_none()
                    && base_section.size.is_multiple_of(0x200)
                    && base_section.offset.is_multiple_of(0x200))
                && (patch_section.encryption_type == 4 || plain || skip),
            "unsupported BKTR base/patch section crypto"
        );
        ensure!(
            base_xts_origin.is_none_or(|origin| base_xts_key.is_some()
                && origin <= base_section.offset
                && origin.is_multiple_of(0x200)),
            "Invalid BKTR whole-body XTS origin"
        );
        if base_section.encryption_type == 3 && base_key.is_none() {
            bail!("BKTR base crypto key unavailable");
        }
        let base = open_stable_input(base_path)?;
        let mut patch = open_stable_input(patch_path)?;
        let base_stamp = SourceStamp::capture(&base)?;
        let patch_stamp = SourceStamp::capture(&patch)?;
        let base_size = base_stamp.length;
        let patch_size = patch_stamp.length;
        ensure!(
            (base_sparse.is_some()
                || base_section
                    .offset
                    .checked_add(base_section.size)
                    .is_some_and(|v| v <= base_size))
                && patch_section
                    .offset
                    .checked_add(patch_section.size)
                    .is_some_and(|v| v <= patch_size),
            "BKTR NCA section exceeds physical file"
        );
        let (mut relocation, crypto) = if plain {
            crate::formats::bktr::collect_plain_indirect(
                &mut patch,
                0,
                patch_size,
                patch_section.offset,
                patch_section.size,
                patch_fs_header,
            )?
        } else if patch_clear {
            crate::formats::bktr::collect_clear_ctr_ex(
                &mut patch,
                patch_size,
                patch_section.offset,
                patch_section.size,
                patch_fs_header,
            )?
        } else {
            // Newer BKTR lookup trees carry an independent authenticated
            // metadata IVFC. Verify every lookup block before trusting either
            // mapping table. Legacy sections without the layer remain supported.
            verify_patch_metadata_integrity(
                &mut patch,
                0,
                patch_size,
                patch_section.offset,
                patch_section.size,
                patch_fs_header,
                &patch_key,
            )?;
            let relocation = collect_relocations_from_reader(
                &mut patch,
                0,
                patch_size,
                patch_section.offset,
                patch_section.size,
                patch_fs_header,
                &patch_key,
            )?;
            let crypto = collect_from_reader(
                &mut patch,
                0,
                patch_size,
                patch_section.offset,
                patch_section.size,
                patch_fs_header,
                &patch_key,
            )?;
            (relocation, crypto)
        };
        ensure!(
            !crypto.entries.is_empty(),
            "BKTR overlay has no crypto mapping"
        );
        validate_and_compact_relocations(&mut relocation, base_section.size, crypto.bktr_offset)?;
        ensure!(
            SourceStamp::capture(&base)? == base_stamp
                && SourceStamp::capture(&patch)? == patch_stamp,
            "BKTR source changed while reading indexes"
        );
        Self::from_validated_parts(
            base,
            patch,
            base_stamp,
            patch_stamp,
            base_section.clone(),
            patch_section.clone(),
            base_key,
            base_xts_key,
            base_xts_origin,
            base_sparse,
            patch_key,
            Arc::new(relocation),
            Arc::new(crypto),
            started,
        )
    }

    /// LibHac CreateVerificationStorage drops the local 0x200-byte FS
    /// header when the original archive is NCA0, *after* indirect mapping.
    /// Adjust the already bounded relocation view before sharing workers.
    pub(crate) fn slice_legacy_prefix(&mut self, prefix: u64) -> Result<()> {
        ensure!(
            self.position == 0 && prefix < self.relocation.virtual_size,
            "Invalid legacy overlay prefix"
        );
        let table = Arc::make_mut(&mut self.relocation);
        let start = table
            .entries
            .partition_point(|e| e.virtual_offset <= prefix)
            .checked_sub(1)
            .ok_or_else(|| anyhow::anyhow!("Legacy overlay prefix is unmapped"))?;
        table.entries.drain(..start);
        let first = &mut table.entries[0];
        first.source_offset = first
            .source_offset
            .checked_add(prefix - first.virtual_offset)
            .ok_or_else(|| anyhow::anyhow!("Legacy overlay source overflow"))?;
        first.virtual_offset = prefix;
        for e in &mut table.entries {
            e.virtual_offset -= prefix;
        }
        table.virtual_size -= prefix;
        Ok(())
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.relocation.virtual_size
    }

    pub(crate) fn shared_template(
        &self,
        base_path: &Path,
        patch_path: &Path,
    ) -> Result<BktrReaderTemplate> {
        ensure!(
            SourceStamp::capture(self.base.get_ref())? == self.base_stamp
                && SourceStamp::capture(self.patch.get_ref())? == self.patch_stamp,
            "BKTR source changed before sharing indexes"
        );
        Ok(BktrReaderTemplate {
            base_path: base_path.to_path_buf(),
            patch_path: patch_path.to_path_buf(),
            base_stamp: self.base_stamp.clone(),
            patch_stamp: self.patch_stamp.clone(),
            base_section: self.base_section.clone(),
            patch_section: self.patch_section.clone(),
            base_key: self.base_key,
            base_xts_key: self.base_xts_key,
            base_xts_origin: self.base_xts_origin,
            base_sparse: self.base_sparse.clone(),
            patch_key: self.patch_key,
            relocation: Arc::clone(&self.relocation),
            crypto: Arc::clone(&self.crypto),
        })
    }

    fn select(&mut self, position: u64) -> io::Result<(usize, BktrRelocationEntry)> {
        let index = span_index(
            &self.relocation.entries,
            position,
            self.relocation.virtual_size,
            &mut self.relocation_hint,
            |entry| entry.virtual_offset,
        )?;
        Ok((index, self.relocation.entries[index].clone()))
    }
}

impl BktrReaderTemplate {
    /// Recheck named sources after parallel workers finish, before the
    /// caller publishes any extracted tree.
    pub(crate) fn validate_sources(&self) -> Result<()> {
        ensure!(
            SourceStamp::capture(&File::open(&self.base_path)?)? == self.base_stamp
                && SourceStamp::capture(&File::open(&self.patch_path)?)? == self.patch_stamp,
            "BKTR source changed while extracting data"
        );
        Ok(())
    }
    pub(crate) fn open(&self) -> Result<BktrVirtualReader> {
        let started = Instant::now();
        let base = open_stable_input(&self.base_path)?;
        let patch = open_stable_input(&self.patch_path)?;
        // Newly opened handles must still satisfy the previously validated
        // section bounds. Never share file positions across worker handles.
        ensure!(
            SourceStamp::capture(&base)? == self.base_stamp
                && SourceStamp::capture(&patch)? == self.patch_stamp,
            "BKTR source identity, size or modification time changed after index validation"
        );
        BktrVirtualReader::from_validated_parts(
            base,
            patch,
            self.base_stamp.clone(),
            self.patch_stamp.clone(),
            self.base_section.clone(),
            self.patch_section.clone(),
            self.base_key,
            self.base_xts_key,
            self.base_xts_origin,
            self.base_sparse.clone(),
            self.patch_key,
            Arc::clone(&self.relocation),
            Arc::clone(&self.crypto),
            started,
        )
    }
}

impl Read for BktrVirtualReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.relocation.virtual_size {
            return Ok(0);
        }
        let (entry_index, entry) = self.select(self.position)?;
        let span_end = self
            .relocation
            .entries
            .get(entry_index + 1)
            .map_or(self.relocation.virtual_size, |next| next.virtual_offset);
        let virtual_remaining = span_end - self.position;
        let count = output
            .len()
            .min(usize::try_from(virtual_remaining).unwrap_or(usize::MAX));
        let source = entry
            .source_offset
            .checked_add(self.position - entry.virtual_offset)
            .ok_or_else(|| io::Error::other("BKTR mapping overflow"))?;
        let actual = if entry.from_patch {
            let index = span_index(
                &self.crypto.entries,
                source,
                self.crypto.bktr_offset,
                &mut self.crypto_hint,
                |crypt| crypt.offset,
            )?;
            let crypt = &self.crypto.entries[index];
            let crypt_end = self
                .crypto
                .entries
                .get(index + 1)
                .map_or(self.crypto.bktr_offset, |next| next.offset)
                .min(self.crypto.bktr_offset);
            if source >= crypt_end {
                return Err(io::Error::other("BKTR encryption boundary exceeded"));
            }
            let take = count.min(usize::try_from(crypt_end - source).unwrap_or(usize::MAX));
            let absolute = self
                .patch_section
                .offset
                .checked_add(source)
                .ok_or_else(|| io::Error::other("BKTR patch physical offset overflow"))?;
            let started = self.profile.as_ref().map(|_| Instant::now());
            read_at(
                &mut self.patch,
                &mut self.patch_reader_at,
                absolute,
                &mut output[..take],
                self.always_seek,
            )?;
            if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                p.patch_io += at.elapsed();
            }
            if crypt.encrypted {
                let started = self.profile.as_ref().map(|_| Instant::now());
                self.patch_ciphers.apply(
                    &self.patch_key,
                    self.crypto.secure_value,
                    crypt.generation,
                    absolute,
                    &mut output[..take],
                )?;
                if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                    p.aes += at.elapsed();
                }
            }
            take
        } else {
            let absolute = self
                .base_section
                .offset
                .checked_add(source)
                .ok_or_else(|| io::Error::other("BKTR base physical offset overflow"))?;
            let started = self.profile.as_ref().map(|_| Instant::now());
            let count = if let Some(map) = self.base_sparse.as_ref() {
                if self.always_seek {
                    self.base_reader_at = None;
                }
                let actual = map.read_raw(
                    &mut self.base,
                    &mut self.base_reader_at,
                    &mut self.sparse_hint,
                    0,
                    source,
                    &mut output[..count],
                )?;
                if actual == 0 {
                    return Err(io::Error::other("Sparse base mapping made no progress"));
                }
                actual
            } else {
                if let Some(xts) = self.base_xts.as_mut() {
                    let origin = self.base_xts_origin.unwrap_or(self.base_section.offset);
                    let position = absolute
                        .checked_sub(origin)
                        .ok_or_else(|| io::Error::other("BKTR XTS position underflow"))?;
                    xts.read_at(&mut self.base, origin, position, &mut output[..count])?;
                } else {
                    read_at(
                        &mut self.base,
                        &mut self.base_reader_at,
                        absolute,
                        &mut output[..count],
                        self.always_seek,
                    )?;
                }
                count
            };
            if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                p.base_io += at.elapsed();
            }
            if let Some(cipher) = self.base_cipher.as_mut() {
                let started = self.profile.as_ref().map(|_| Instant::now());
                if self.base_cipher_at != Some(absolute) {
                    cipher.seek(absolute);
                }
                cipher.apply_keystream(&mut output[..count]);
                self.base_cipher_at = Some(absolute + count as u64);
                if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                    p.aes += at.elapsed();
                }
            }
            count
        };
        if let Some(p) = &mut self.profile {
            p.bytes += actual as u64;
            p.reads += 1;
        }
        self.position += actual as u64;
        Ok(actual)
    }
}

/// BKTR work units normally read adjacent physical spans. Reusing each
/// reader's position avoids needless seeks without ever sharing file handles
/// or AES state between workers. On any read error the hint is invalidated.
fn read_at(
    reader: &mut BufReader<File>,
    next_at: &mut Option<u64>,
    absolute: u64,
    output: &mut [u8],
    always_seek: bool,
) -> io::Result<()> {
    let previous = next_at.take();
    let end = absolute
        .checked_add(output.len() as u64)
        .ok_or_else(|| io::Error::other("BKTR physical read overflow"))?;
    if always_seek || previous != Some(absolute) {
        // Nearby relocations often point into the same buffered page.
        // seek_relative can retain the BufReader cache instead of dropping
        // it on every non-contiguous logical mapping. Limit relative seeks
        // to the buffer's capacity and use absolute seeks otherwise.
        let relative = previous
            .filter(|_| !always_seek)
            .map(|at| i128::from(absolute) - i128::from(at))
            .filter(|delta| delta.unsigned_abs() <= reader.capacity() as u128);
        if let Some(delta) = relative {
            reader.seek_relative(delta as i64)?;
        } else {
            reader.seek(SeekFrom::Start(absolute))?;
        }
    }
    reader.read_exact(output)?;
    *next_at = Some(end);
    Ok(())
}

fn make_ctr(key: &[u8; 16], counter: &[u8; 16]) -> Result<CachedCtr> {
    // The prefix occupies exactly the high 64 bits. The low 64 bits
    // encode the absolute 16-byte block index (Stage254 independent
    // LibHac reference). Seek skips without re-expanding the AES key.
    let mut iv = *counter;
    iv[8..16].fill(0);
    Ok(CachedCtr::new_from_slices(key, &iv)?)
}

impl Seek for BktrVirtualReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let current = i128::from(self.position);
        let size = i128::from(self.relocation.virtual_size);
        let target = match pos {
            SeekFrom::Start(value) => i128::from(value),
            SeekFrom::End(value) => size + i128::from(value),
            SeekFrom::Current(value) => current + i128::from(value),
        };
        if !(0..=size).contains(&target) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BKTR seek outside virtual section",
            ));
        }
        self.position = target as u64;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::nca_ctr_xcrypt_range;
    use crate::formats::bktr::AesCtrExEntry;
    use crate::formats::nca::{NCA_XTS_HEADER_SIZE, decrypt_header, derive_section_key};
    use crate::formats::ncz_stream::decompress_ncz_region_to_nca;
    use crate::keys::KeySet;
    use crate::ops::container::list_entries;
    use crate::ops::native_compressed::{
        CompressedBktrReader, validate_compressed_bktr_layout_after_verified_patch,
    };
    use anyhow::Context;
    use sha2::Digest;
    use std::io::{BufWriter, Write};
    use std::sync::atomic::AtomicBool;
    use std::{collections::BTreeMap, fs, path::Path};

    fn hash_sandbox_files(root: &Path) -> Result<BTreeMap<std::path::PathBuf, (u64, String)>> {
        let mut result = BTreeMap::new();
        let mut pending = vec![root.to_path_buf()];
        let mut buffer = vec![0u8; 1024 * 1024];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                let path = entry?.path();
                let meta = fs::symlink_metadata(&path)?;
                ensure!(
                    !meta.file_type().is_symlink(),
                    "Unexpected symlink in sandbox RomFS"
                );
                if meta.is_dir() {
                    pending.push(path);
                    continue;
                }
                ensure!(meta.is_file(), "Unrecognized sandbox RomFS object");
                let mut hasher = sha2::Sha256::new();
                let mut reader = File::open(&path)?;
                loop {
                    let n = reader.read(&mut buffer)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buffer[..n]);
                }
                result.insert(
                    path.strip_prefix(root)?.to_path_buf(),
                    (meta.len(), hex::encode(hasher.finalize())),
                );
            }
        }
        Ok(result)
    }

    #[test]
    fn physical_cursor_reuses_contiguous_reads_and_recovers_after_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("physical.bin");
        fs::write(&path, (0u8..=255).collect::<Vec<_>>())?;
        let mut reader = BufReader::with_capacity(32, File::open(&path)?);
        let mut next = None;
        let mut bytes = [0u8; 8];
        read_at(&mut reader, &mut next, 8, &mut bytes, false)?;
        assert_eq!(&bytes, &[8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(next, Some(16));
        // The first 32-byte physical read starts at offset 8. A logical
        // jump within that page must not issue another underlying read.
        let mut physical = reader.get_ref();
        let physical_end = physical.stream_position()?;
        assert_eq!(physical_end, 40);
        read_at(&mut reader, &mut next, 20, &mut bytes, false)?;
        assert_eq!(&bytes, &[20, 21, 22, 23, 24, 25, 26, 27]);
        assert_eq!(reader.get_ref().stream_position()?, physical_end);
        read_at(&mut reader, &mut next, 16, &mut bytes, false)?;
        assert_eq!(&bytes, &[16, 17, 18, 19, 20, 21, 22, 23]);
        assert_eq!(next, Some(24));
        read_at(&mut reader, &mut next, 3, &mut bytes, false)?;
        assert_eq!(&bytes, &[3, 4, 5, 6, 7, 8, 9, 10]);
        assert!(read_at(&mut reader, &mut next, 252, &mut bytes, false).is_err());
        assert_eq!(next, None, "failed reads must not retain cursor hints");
        read_at(&mut reader, &mut next, 0, &mut bytes, false)?;
        assert_eq!(&bytes, &[0, 1, 2, 3, 4, 5, 6, 7]);
        read_at(&mut reader, &mut next, 8, &mut bytes, true)?;
        assert_eq!(&bytes, &[8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(next, Some(16));
        Ok(())
    }

    #[test]
    #[ignore = "requires a real base/patch Program NCZ pair with compressed BKTR metadata in disposable NSRP_ROOT"]
    fn inspect_real_compressed_bktr_index() -> Result<()> {
        let root = std::path::PathBuf::from(
            std::env::var_os("NSRP_ROOT")
                .ok_or_else(|| anyhow::anyhow!("NSRP_ROOT (isolated QA directory) is required"))?,
        );
        ensure!(
            root.to_string_lossy().contains("SAFETY"),
            "Refusing to prepare test NCAs outside an isolated QA sandbox"
        );
        let sample = root.join("legacy_sample.nsz");
        let keys = KeySet::load(&root.join("prod.keys"), Some(&root.join("title.keys")))?;
        let items = list_entries(&sample, true)?;
        let mut source = File::open(&sample)?;
        let mut selected = Vec::new();
        for item in items {
            if !item.name.ends_with(".ncz") {
                continue;
            }
            let mut header = [0u8; NCA_XTS_HEADER_SIZE];
            source.seek(SeekFrom::Start(item.offset))?;
            source.read_exact(&mut header)?;
            if let Ok(info) = decrypt_header(&header, &keys)
                && info.content_type == 0
                && info.sections.iter().any(|sec| sec.encryption_type == 4)
            {
                selected.push((item, true));
                continue;
            }
            if let Ok(info) = decrypt_header(&header, &keys)
                && info.content_type == 0
                && info.sections.iter().any(|sec| {
                    let at = 0x400 + sec.index * 0x200;
                    info.decrypted_header[at + 2] == 0 && sec.encryption_type == 3
                })
            {
                selected.push((item, false));
            }
        }
        ensure!(selected.len() == 2, "Expected base+patch NCA Program pair");
        let scratch = tempfile::Builder::new()
            .prefix("stage8_real_bktr_index_")
            .tempdir_in(&root)?;
        let mut base = None;
        let mut update = None;
        for (item, patch) in &selected {
            let path = scratch
                .path()
                .join(if *patch { "update.nca" } else { "base.nca" });
            let mut output = BufWriter::new(File::create(&path)?);
            decompress_ncz_region_to_nca(
                &mut source,
                item.offset,
                item.size,
                &mut output,
                &AtomicBool::new(false),
                |_, _| {},
            )?;
            output.flush()?;
            if *patch {
                update = Some(path);
            } else {
                base = Some(path);
            }
        }
        let base = base.ok_or_else(|| anyhow::anyhow!("Base missing"))?;
        let update = update.ok_or_else(|| anyhow::anyhow!("Update missing"))?;
        let mut base_head = [0u8; NCA_XTS_HEADER_SIZE];
        let mut update_head = [0u8; NCA_XTS_HEADER_SIZE];
        File::open(&base)?.read_exact(&mut base_head)?;
        File::open(&update)?.read_exact(&mut update_head)?;
        let base_info = decrypt_header(&base_head, &keys)?;
        let update_info = decrypt_header(&update_head, &keys)?;
        let base_section = base_info
            .sections
            .iter()
            .find(|sec| {
                let at = 0x400 + sec.index * 0x200;
                base_info.decrypted_header[at + 2] == 0
            })
            .ok_or_else(|| anyhow::anyhow!("Base RomFS missing"))?;
        let patch_section = update_info
            .sections
            .iter()
            .find(|sec| sec.encryption_type == 4)
            .ok_or_else(|| anyhow::anyhow!("Patch RomFS missing"))?;
        let fs_start = 0x400 + patch_section.index * 0x200;
        let fs_header = &update_info.decrypted_header[fs_start..fs_start + 0x200];
        let mut reader = BktrVirtualReader::open(
            &base,
            &update,
            base_section,
            patch_section,
            fs_header,
            (base_section.encryption_type == 3)
                .then(|| derive_section_key(&base_info, &keys))
                .transpose()?,
            derive_section_key(&update_info, &keys)?,
        )?;
        let levels = u32::from_le_bytes(fs_header[0x14..0x18].try_into()?);
        ensure!(levels >= 2, "Invalid BKTR RomFS layer count: {levels}");
        let last = 0x18 + (levels as usize - 2) * 0x18;
        ensure!(
            last + 8 <= fs_header.len(),
            "BKTR RomFS layer table exceeds its NCA header"
        );
        let data_offset = u64::from_le_bytes(fs_header[last..last + 8].try_into()?);
        let table_offset = u64::from_le_bytes(fs_header[0x178..0x180].try_into()?);
        let table_size = u64::from_le_bytes(fs_header[0x180..0x188].try_into()?);
        ensure!(
            (0x8000..=32 * 1024 * 1024).contains(&table_size)
                && table_size % 0x4000 == 0
                && table_offset > 0,
            "This diagnostic requires bounded compressed BKTR metadata; input offset={table_offset:#x} size={table_size:#x}"
        );
        // The production decoder supports both single-leaf and multi-leaf
        // BucketTrees. Require its complete geometry check instead of
        // assuming the one 0x8000-byte fixture used in Stage 39.
        let virtual_size = reader.virtual_size();
        validate_compressed_bktr_layout_after_verified_patch(fs_header, virtual_size)?;
        let tree_start = data_offset
            .checked_add(table_offset)
            .context("BKTR compression tree offset overflow")?;
        ensure!(
            tree_start
                .checked_add(table_size)
                .is_some_and(|end| end <= reader.virtual_size()),
            "BKTR compression tree lies outside the virtual RomFS"
        );
        reader.seek(SeekFrom::Start(tree_start))?;
        let mut table = vec![0u8; table_size as usize];
        reader.read_exact(&mut table)?;
        eprintln!(
            "COMPRESSED_BKTR_INDEX virtual_size={:#x} data_offset={:#x} table_offset={:#x} table_bytes={:#x} root_header={} leaf_header={}",
            reader.virtual_size(),
            data_offset,
            table_offset,
            table_size,
            hex::encode(&table[..0x40]),
            hex::encode(&table[0x4000..0x4040])
        );
        for i in 0..2.min((table_size as usize - 0x4010) / 0x18) {
            let at = 0x4010 + i * 0x18;
            eprintln!(
                "COMPRESSED_BKTR_ENTRY index={} virtual={:#x} physical={:#x} type={} physical_size={:#x} reserved={}",
                i,
                u64::from_le_bytes(table[at..at + 8].try_into()?),
                u64::from_le_bytes(table[at + 8..at + 16].try_into()?),
                table[at + 16],
                u32::from_le_bytes(table[at + 20..at + 24].try_into()?),
                hex::encode(&table[at + 17..at + 20]),
            );
        }
        // Validate the complete compressed lookup and actual raw LZ4 data
        // from the independently decrypted BKTR overlay. Reading at three
        // widely separated locations exercises its seek/mapping logic while
        // avoiding a full game extraction or any writes outside scratch.
        let mut compressed =
            CompressedBktrReader::open_from_verified_bktr(reader, fs_header, virtual_size)?;
        let logical = compressed.logical_size();
        ensure!(logical > 0, "Real compressed BKTR reports an empty RomFS");
        for offset in [0, logical / 2, logical.saturating_sub(512)] {
            let take = (logical - offset).min(512) as usize;
            let mut probe = vec![0u8; take];
            compressed.seek(SeekFrom::Start(offset))?;
            compressed.read_exact(&mut probe)?;
            eprintln!(
                "STAGE40_COMPRESSED_BKTR_READ offset={offset:#x} bytes={take} sha256={}",
                hex::encode(sha2::Sha256::digest(&probe)),
            );
        }
        eprintln!(
            "STAGE40_COMPRESSED_BKTR_VARIANT_PASS tree_bytes={table_size} logical_bytes={logical}"
        );
        if fs_header[5] == 1 {
            ensure!(
                CompressedBktrReader::open(
                    std::io::Cursor::new(Vec::<u8>::new()),
                    fs_header,
                    virtual_size,
                )
                .is_err(),
                "Unauthenticated raw reader unexpectedly accepted metadata-hashed BKTR"
            );
            let mut modified = fs_header.to_vec();
            modified[0x1b0] ^= 1;
            ensure!(
                BktrVirtualReader::open(
                    &base,
                    &update,
                    base_section,
                    patch_section,
                    &modified,
                    (base_section.encryption_type == 3)
                        .then(|| derive_section_key(&base_info, &keys))
                        .transpose()?,
                    derive_section_key(&update_info, &keys)?,
                )
                .is_err(),
                "Forged authenticated metadata digest must fail"
            );
            modified = fs_header.to_vec();
            modified[0x190..0x194].copy_from_slice(&u32::MAX.to_le_bytes());
            ensure!(
                BktrVirtualReader::open(
                    &base,
                    &update,
                    base_section,
                    patch_section,
                    &modified,
                    (base_section.encryption_type == 3)
                        .then(|| derive_section_key(&base_info, &keys))
                        .transpose()?,
                    derive_section_key(&update_info, &keys)?,
                )
                .is_err(),
                "Invalid compressed BucketTree entry count must fail before access"
            );
            eprintln!(
                "STAGE41_HASHED_BKTR_TAMPER_REJECT_PASS sha256=1 invalid_index=1 unauthenticated_open=1"
            );
        }
        if std::env::var_os("NSRP_STAGE41_VERIFY_ROMS").is_some() {
            // The native extractor is never permitted to write outside the
            // uniquely owned sandbox. This exercises ALL compressed blocks,
            // not only the three probes in the earlier diagnostic.
            let reference_executable = std::env::var_os("NSRP_STAGE41_HACTOOLNET_REFERENCE");
            let reference_out = scratch.path().join("libhac");
            let reference_first = reference_executable.is_some()
                && std::env::var("NSRP_STAGE52_BKTR_ORDER").ok().as_deref() == Some("libhac_first");
            let run_reference = || -> Result<u128> {
                let executable = reference_executable
                    .as_ref()
                    .context("Independent LibHac executable missing")?;
                let started = std::time::Instant::now();
                let process = std::process::Command::new(executable)
                    .arg("--disablekeywarns")
                    .arg("--suppresskeys")
                    .arg("--enablehash")
                    .arg("--keyset")
                    .arg(root.join("prod.keys"))
                    .arg("--titlekeys")
                    .arg(root.join("title.keys"))
                    .arg("--basenca")
                    .arg(&base)
                    .arg("--romfsdir")
                    .arg(&reference_out)
                    .arg(&update)
                    .output()?;
                let elapsed_ms = started.elapsed().as_millis();
                ensure!(
                    process.status.success(),
                    "Independent LibHac extraction failed: {}",
                    String::from_utf8_lossy(&process.stderr)
                );
                Ok(elapsed_ms)
            };
            let reference_ms_before_native = if reference_first {
                Some(run_reference()?)
            } else {
                None
            };
            let native_out = scratch.path().join("native");
            let native_start = std::time::Instant::now();
            let stats = crate::ops::native_fs::unpack_patched_nca(
                &update,
                &base,
                &native_out,
                &keys,
                &AtomicBool::new(false),
                true,
                false,
            )?;
            let native_extract_ms = native_start.elapsed().as_millis();
            // NativeFsStats writes a named "romfs" child. LibHac's
            // --romfsdir writes its files directly at the requested path.
            // Compare relative game paths, not these wrapper directories.
            let native_files = hash_sandbox_files(&native_out.join("romfs"))?;
            ensure!(
                stats.romfs_files == native_files.len() && !native_files.is_empty(),
                "Native authenticated compressed BKTR extraction file count mismatch"
            );
            eprintln!(
                "STAGE41_NATIVE_HASHED_BKTR_FULL_EXTRACT_PASS files={} tree_bytes={table_size}",
                native_files.len()
            );
            if reference_executable.is_some() {
                let libhac_extract_ms = if let Some(time) = reference_ms_before_native {
                    time
                } else {
                    run_reference()?
                };
                let reference_files = hash_sandbox_files(&reference_out)?;
                eprintln!(
                    "STAGE41_BKTR_INDEPENDENT_FILE_COUNTS native={} libhac={}",
                    native_files.len(),
                    reference_files.len()
                );
                if native_files != reference_files {
                    for (name, value) in native_files
                        .iter()
                        .filter(|(name, value)| reference_files.get(*name) != Some(*value))
                        .take(5)
                    {
                        eprintln!(
                            "STAGE41_BKTR_DIFF native_path={} native={:?} reference={:?}",
                            name.display(),
                            value,
                            reference_files.get(name)
                        );
                    }
                    for (name, value) in reference_files
                        .iter()
                        .filter(|(name, _)| !native_files.contains_key(*name))
                        .take(5)
                    {
                        eprintln!(
                            "STAGE41_BKTR_EXTRA_REFERENCE path={} value={:?}",
                            name.display(),
                            value,
                        );
                    }
                }
                ensure!(
                    reference_files == native_files,
                    "Native BKTR files differ in names, sizes or SHA-256 from independent LibHac extraction"
                );
                eprintln!(
                    "STAGE41_NATIVE_BKTR_LIBHAC_EXACT_SHA_MATCH files={} tree_bytes={table_size}",
                    native_files.len()
                );
                let order = if reference_first {
                    "libhac_then_native"
                } else {
                    "native_then_libhac"
                };
                eprintln!(
                    "STAGE51_BKTR_EXTRACT_TIMING native_ms={native_extract_ms} libhac_ms={libhac_extract_ms} files={} tree_bytes={table_size} order={order} cache=uncontrolled hashes_outside_times",
                    native_files.len()
                );
                eprintln!(
                    "STAGE52_BKTR_BENCH_ORDER native_ms={native_extract_ms} libhac_ms={libhac_extract_ms} order={order} native_sort={} native_workers={} files={} tree_bytes={table_size}",
                    std::env::var("NSRP_BKTR_BENCH_IO_ORDER").unwrap_or_else(|_| "tree".to_owned()),
                    std::env::var("NSRP_BKTR_BENCH_WORKERS").unwrap_or_else(|_| "auto".to_owned()),
                    native_files.len()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn stage2520_hot_patch_cipher_cache_preserves_all_generations() -> Result<()> {
        let key = [0x34; 16];
        let secure = 0x12345678u32;
        let mut cache = PatchCipherCache::default();
        let check = |cache: &mut PatchCipherCache,
                     generation: u32,
                     offset: u64,
                     size: usize|
         -> Result<()> {
            let mut got = vec![0x6a; size];
            let mut expected = got.clone();
            let counter = aes_ctr_ex_counter(secure, generation);
            crate::crypto::nca_ctr_xcrypt_range(&mut expected, &key, &counter, offset)?;
            cache.apply(&key, secure, generation, offset, &mut got)?;
            assert_eq!(got, expected);
            assert!(cache.inactive.len() + usize::from(cache.hot.is_some()) <= 64);
            Ok(())
        };
        for i in 0..4096 {
            check(&mut cache, 7, i * 31, 31)?;
        }
        assert_eq!(cache.cold_lookups, 1);
        println!(
            "STAGE2520_BKTR reads=4096 cold_lookup_paths={} former_multi_map_access_per_read=true",
            cache.cold_lookups
        );
        for i in 0..200 {
            check(&mut cache, i, 32768 + i as u64 * 19, 37)?;
            check(&mut cache, 7, 200 - i as u64, 53)?;
        }
        for i in (0..64).rev() {
            check(&mut cache, i, 5, 41)?;
        }
        Ok(())
    }

    #[test]
    fn stage168_mapping_hints_match_binary_search_for_sequential_and_random_reads() -> Result<()> {
        let entries = (0..32768u64).map(|i| i * 4096).collect::<Vec<_>>();
        let limit = 32768 * 4096;
        let mut hint = 0;
        for p in (0..limit).step_by(251) {
            let expected = entries.partition_point(|&entry| entry <= p) - 1;
            assert_eq!(
                span_index(&entries, p, limit, &mut hint, |&entry| entry)?,
                expected
            );
        }
        let mut state = 0x8356a44du64;
        for _ in 0..100_000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let p = state % limit;
            assert_eq!(
                span_index(&entries, p, limit, &mut hint, |&entry| entry)?,
                entries.partition_point(|&entry| entry <= p) - 1
            );
        }
        assert!(span_index(&entries, limit, limit, &mut hint, |&entry| entry).is_err());
        assert!(span_index(&entries[1..], 0, limit, &mut hint, |&entry| entry).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "synthetic timing, run separately outside the regression suite"]
    fn stage170_mapping_lookup_benchmark() -> Result<()> {
        let entries = (0..32768u64).map(|i| i * 4096).collect::<Vec<_>>();
        let limit = 32768 * 4096;
        let positions = (0..limit).step_by(127).collect::<Vec<_>>();
        for order in [false, true, true, false] {
            let start = Instant::now();
            let mut total = 0u64;
            let mut hint = 0;
            if order {
                for &p in &positions {
                    total += span_index(
                        &entries,
                        std::hint::black_box(p),
                        limit,
                        &mut hint,
                        |&entry| entry,
                    )? as u64;
                }
            } else {
                for &p in &positions {
                    total += (entries.partition_point(|&entry| entry <= std::hint::black_box(p))
                        - 1) as u64;
                }
            }
            println!(
                "STAGE170_MAPPING cached={order} queries={} elapsed_us={} checksum={}",
                positions.len(),
                start.elapsed().as_micros(),
                std::hint::black_box(total)
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires independent synthetic Stage252 composite reference"]
    fn stage253_composite_bktr_compressed_overlay_matches_independent_bytes() -> Result<()> {
        use crate::ops::native_compressed::CompressedBktrReader;
        use sha2::{Digest, Sha256};
        let root = std::env::current_dir()?.join("_qa/stage252_bktr_composite");
        let base_path = root.join("base.bin");
        let patch_path = root.join("patch.bin");
        let fs_header = fs::read(root.join("fs.bin"))?;
        let expected_raw = fs::read(root.join("raw.bin"))?;
        let expected = fs::read(root.join("decoded.bin"))?;
        assert_eq!(
            hex::encode(Sha256::digest(&expected_raw)),
            "61929b0bc869b154e1be183a7bf83e381389f59be18fde98acf8b02015149de0"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&expected)),
            "a49177a4bdaf1ae0c8b8b465e622a69f7242a8c54fcc8dce344d079e721e8008"
        );
        let base = NcaSection {
            index: 0,
            offset: 0x4000,
            size: 350208,
            encryption_type: 1,
            counter: [0; 16],
        };
        let patch = NcaSection {
            index: 0,
            offset: 0x4000,
            size: 475136,
            encryption_type: 4,
            counter: [0; 16],
        };
        let key = [0x42; 16];
        let begin = Instant::now();
        let mut reader = BktrVirtualReader::open(
            &base_path,
            &patch_path,
            &base,
            &patch,
            &fs_header,
            None,
            key,
        )?;
        assert_eq!(
            u32::from_le_bytes(fs_header[0x118..0x11c].try_into()?),
            1367,
            "original relocation record count changed"
        );
        let compact_relocations = reader.relocation.entries.len();
        assert!((1..=1367).contains(&compact_relocations));
        assert_eq!(reader.crypto.entries.len(), 2816);
        let template = reader.shared_template(&base_path, &patch_path)?;
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, expected_raw);
        let raw_time = begin.elapsed();
        let begin = Instant::now();
        let mut compressed = CompressedBktrReader::open_from_verified_bktr(
            template.open()?,
            &fs_header,
            expected_raw.len() as u64,
        )?;
        let index = compressed.shared_index();
        let mut actual = Vec::new();
        compressed.read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
        let decode_time = begin.elapsed();
        let begin = Instant::now();
        std::thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for worker in 0..4 {
                let template = &template;
                let index = &index;
                let expected = &expected;
                let physical = expected_raw.len() as u64;
                handles.push(scope.spawn(move || -> Result<()> {
                    let mut r =
                        CompressedBktrReader::open_shared(template.open()?, index, physical)?;
                    let from = expected.len() * worker / 4;
                    let to = expected.len() * (worker + 1) / 4;
                    r.seek(SeekFrom::Start(from as u64))?;
                    let mut output = vec![0; to - from];
                    r.read_exact(&mut output)?;
                    assert_eq!(&output, &expected[from..to]);
                    for i in 0..100 {
                        let from = (i * 7919 + worker * 167) % (expected.len() - 2048);
                        r.seek(SeekFrom::Start(from as u64))?;
                        let mut output = [0u8; 2048];
                        r.read_exact(&mut output)?;
                        assert_eq!(&output[..], &expected[from..from + 2048]);
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| anyhow::anyhow!("composite worker failed"))??;
            }
            Ok(())
        })?;
        assert!(
            BktrVirtualReader::open(
                &base_path,
                &root.join("patch_bad_boundary.bin"),
                &base,
                &patch,
                &fs_header,
                None,
                key
            )
            .is_err()
        );
        let sparse = fs::read(root.join("fs_sparse.bin"))?;
        assert!(
            BktrVirtualReader::open(&base_path, &patch_path, &base, &patch, &sparse, None, key)
                .is_err()
        );
        template.validate_sources()?;
        let scratch = tempfile::tempdir()?;
        let pristine = fs::read(&patch_path)?;
        let reloc_at = u64::from_le_bytes(fs_header[0x100..0x108].try_into()?) as usize;
        let crypto_at = u64::from_le_bytes(fs_header[0x120..0x128].try_into()?) as usize;
        for (label, at) in [
            ("relocation-root", 0x4000 + reloc_at + 24),
            ("crypto-count", 0x4000 + crypto_at + 4),
            ("crypto-root", 0x4000 + crypto_at + 24),
        ] {
            let corrupt = scratch.path().join(label);
            let mut changed = pristine.clone();
            changed[at] ^= 1;
            fs::write(&corrupt, changed)?;
            assert!(
                BktrVirtualReader::open(&base_path, &corrupt, &base, &patch, &fs_header, None, key)
                    .is_err(),
                "{label}"
            );
        }
        let copy = scratch.path().join("patch-copy.bin");
        fs::write(&copy, &pristine)?;
        let copy_reader =
            BktrVirtualReader::open(&base_path, &copy, &base, &patch, &fs_header, None, key)?;
        let copy_template = copy_reader.shared_template(&base_path, &copy)?;
        copy_template.validate_sources()?;
        drop(copy_reader);
        let old_modified = fs::metadata(&copy)?.modified()?;
        File::options().write(true).open(&copy)?.set_times(
            std::fs::FileTimes::new()
                .set_modified(old_modified + std::time::Duration::from_secs(60)),
        )?;
        assert!(copy_template.validate_sources().is_err());
        assert!(copy_template.open().is_err());
        assert_eq!(fs::read(&patch_path)?, pristine);
        eprintln!("STAGE274_ROOT_AND_SOURCE_CHECKS PASS");
        eprintln!(
            "STAGE253_COMPOSITE raw={} logical={} relocation=1367->{compact_relocations} crypto=2816 raw_us={} decode_us={} workers_plus_random_us={}",
            expected_raw.len(),
            expected.len(),
            raw_time.as_micros(),
            decode_time.as_micros(),
            begin.elapsed().as_micros()
        );
        Ok(())
    }

    #[test]
    fn virtual_reads_cross_base_patch_and_crypto_boundaries() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base_path = temp.path().join("base.bin");
        let patch_path = temp.path().join("patch.bin");
        fs::write(&base_path, b"ABCDEFGHIJKLMNOP")?;
        let patch_key = [0x42u8; 16];
        let secure = 0x11223344u32;
        let mut encrypted = *b"12345678";
        nca_ctr_xcrypt_range(
            &mut encrypted[..4],
            &patch_key,
            &aes_ctr_ex_counter(secure, 7),
            0,
        )?;
        nca_ctr_xcrypt_range(
            &mut encrypted[4..],
            &patch_key,
            &aes_ctr_ex_counter(secure, 9),
            4,
        )?;
        fs::write(&patch_path, encrypted)?;
        let base_stamp = SourceStamp::capture(&File::open(&base_path)?)?;
        let patch_stamp = SourceStamp::capture(&File::open(&patch_path)?)?;
        let mut virtual_reader = BktrVirtualReader {
            base: BufReader::new(File::open(&base_path)?),
            patch: BufReader::new(File::open(&patch_path)?),
            base_section: NcaSection {
                index: 0,
                offset: 0,
                size: 16,
                encryption_type: 1,
                counter: [0u8; 16],
            },
            patch_section: NcaSection {
                index: 0,
                offset: 0,
                size: 8,
                encryption_type: 4,
                counter: [0u8; 16],
            },
            base_key: None,
            base_stamp,
            patch_stamp,
            patch_key,
            relocation: Arc::new(BktrRelocationTable {
                virtual_size: 24,
                entries: vec![
                    BktrRelocationEntry {
                        virtual_offset: 0,
                        source_offset: 0,
                        from_patch: false,
                    },
                    BktrRelocationEntry {
                        virtual_offset: 8,
                        source_offset: 0,
                        from_patch: true,
                    },
                    BktrRelocationEntry {
                        virtual_offset: 16,
                        source_offset: 8,
                        from_patch: false,
                    },
                ],
            }),
            crypto: Arc::new(BktrSectionInfo {
                section_offset: 0,
                section_size: 8,
                bktr_offset: 8,
                secure_value: secure,
                entries: vec![
                    AesCtrExEntry {
                        offset: 0,
                        encrypted: true,
                        generation: 7,
                    },
                    AesCtrExEntry {
                        offset: 4,
                        encrypted: true,
                        generation: 9,
                    },
                ],
            }),
            position: 0,
            relocation_hint: 0,
            crypto_hint: 0,
            sparse_hint: 0,
            base_xts_key: None,
            base_xts_origin: None,
            base_sparse: None,
            base_xts: None,
            base_cipher: None,
            base_cipher_at: None,
            patch_ciphers: PatchCipherCache::default(),
            base_reader_at: None,
            patch_reader_at: None,
            always_seek: false,
            profile: None,
        };
        let mut full = Vec::new();
        virtual_reader.read_to_end(&mut full)?;
        assert_eq!(&full, b"ABCDEFGH12345678IJKLMNOP");
        assert_eq!(virtual_reader.seek(SeekFrom::Start(7))?, 7);
        let mut across = [0u8; 10];
        virtual_reader.read_exact(&mut across)?;
        assert_eq!(&across, b"H12345678I");
        assert!(virtual_reader.seek(SeekFrom::End(1)).is_err());
        let template = virtual_reader.shared_template(&base_path, &patch_path)?;
        let mut worker = template.open()?;
        let mut independent = Vec::new();
        worker.read_to_end(&mut independent)?;
        assert_eq!(independent, full, "shared BKTR index changed worker output");
        drop(worker);
        let replacement = temp.path().join("different-patch.bin");
        fs::write(&replacement, encrypted)?;
        let different = virtual_reader.shared_template(&base_path, &replacement)?;
        assert!(
            different.open().is_err(),
            "same-sized different source silently accepted"
        );
        fs::write(&patch_path, b"short")?;
        assert!(
            template.open().is_err(),
            "changed BKTR source length was silently accepted"
        );
        Ok(())
    }

    #[test]
    fn stage8005_compacted_bktr_preserves_crypto_boundaries_and_random_reads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base_path = dir.path().join("base.bin");
        let patch_path = dir.path().join("patch.bin");
        let base_plain: Vec<u8> = (0..1024).map(|i| ((i * 17 + 5) % 251) as u8).collect();
        let patch_plain: Vec<u8> = (0..1024).map(|i| ((i * 29 + 11) % 253) as u8).collect();
        let base_key = [0x31; 16];
        let patch_key = [0x42; 16];
        let base_section = NcaSection {
            index: 0,
            offset: 64,
            size: 1024,
            encryption_type: 3,
            counter: aes_ctr_ex_counter(0x10203040, 3),
        };
        let patch_section = NcaSection {
            index: 0,
            offset: 128,
            size: 1024,
            encryption_type: 6,
            counter: [0; 16],
        };
        let crypto = Arc::new(BktrSectionInfo {
            section_offset: patch_section.offset,
            section_size: patch_section.size,
            bktr_offset: patch_section.size,
            secure_value: 0x11223344,
            entries: [(0, true, 3), (97, false, 3), (211, true, 7), (514, true, 3)]
                .into_iter()
                .map(|(offset, encrypted, generation)| AesCtrExEntry {
                    offset,
                    encrypted,
                    generation,
                })
                .collect(),
        });
        let mut base_bytes = vec![0x9a; base_section.offset as usize];
        base_bytes.extend_from_slice(&base_plain);
        nca_ctr_xcrypt_range(
            &mut base_bytes[base_section.offset as usize..],
            &base_key,
            &base_section.counter,
            base_section.offset,
        )?;
        fs::write(&base_path, base_bytes)?;
        let mut patch_bytes = vec![0xb7; patch_section.offset as usize];
        patch_bytes.extend_from_slice(&patch_plain);
        for (i, entry) in crypto.entries.iter().enumerate() {
            let end = crypto.entries.get(i + 1).map_or(1024, |next| next.offset);
            if entry.encrypted {
                let start = patch_section.offset + entry.offset;
                nca_ctr_xcrypt_range(
                    &mut patch_bytes[start as usize..(patch_section.offset + end) as usize],
                    &patch_key,
                    &aes_ctr_ex_counter(crypto.secure_value, entry.generation),
                    start,
                )?;
            }
        }
        fs::write(&patch_path, patch_bytes)?;
        let base_stamp = SourceStamp::capture(&File::open(&base_path)?)?;
        let patch_stamp = SourceStamp::capture(&File::open(&patch_path)?)?;
        let mut fragmented = BktrRelocationTable {
            virtual_size: 2176,
            entries: Vec::new(),
        };
        for (virtual_start, source_start, length, step, from_patch) in [
            (0, 0, 512, 7, false),
            (512, 0, 1024, 5, true),
            (1536, 256, 256, 11, false),
            (1792, 768, 128, 11, false),
            (1920, 512, 256, 11, true),
        ] {
            for offset in (0..length).step_by(step) {
                fragmented.entries.push(BktrRelocationEntry {
                    virtual_offset: virtual_start + offset,
                    source_offset: source_start + offset,
                    from_patch,
                });
            }
        }
        let mut compact = fragmented.clone();
        validate_and_compact_relocations(&mut compact, 1024, 1024)?;
        assert_eq!(compact.entries.len(), 5);
        let original_records = fragmented.entries.len();
        let expected = [
            &base_plain[..512],
            &patch_plain[..],
            &base_plain[256..512],
            &base_plain[768..896],
            &patch_plain[512..768],
        ]
        .concat();
        let make_reader = |relocation| {
            BktrVirtualReader::from_validated_parts(
                open_stable_input(&base_path)?,
                open_stable_input(&patch_path)?,
                base_stamp.clone(),
                patch_stamp.clone(),
                base_section.clone(),
                patch_section.clone(),
                Some(base_key),
                None,
                None,
                None,
                patch_key,
                Arc::new(relocation),
                Arc::clone(&crypto),
                Instant::now(),
            )
        };
        let mut original = make_reader(fragmented)?;
        let mut reader = make_reader(compact)?;
        let mut read_counts = Vec::new();
        for current in [&mut original, &mut reader] {
            current.profile = Some(BktrReaderProfile::default());
            let mut actual = vec![0; expected.len()];
            current.read_exact(&mut actual)?;
            assert_eq!(actual, expected);
            assert_eq!(current.read(&mut [0; 1])?, 0);
            read_counts.push(current.profile.as_ref().unwrap().reads);
            current.profile = None;
        }
        assert_eq!(
            read_counts[1], 9,
            "clear and crypto boundaries still split reads"
        );
        assert!(read_counts[0] > read_counts[1] * 8);
        let template = reader.shared_template(&base_path, &patch_path)?;
        for worker in 0..4 {
            let mut current = template.open()?;
            for i in 0..64 {
                let from = (i * 7919 + worker * 167) % (expected.len() - 65);
                current.seek(SeekFrom::Start(from as u64))?;
                let mut actual = [0; 65];
                current.read_exact(&mut actual)?;
                assert_eq!(&actual[..], &expected[from..from + actual.len()]);
            }
        }
        let mut legacy = template.open()?;
        legacy.slice_legacy_prefix(7)?;
        let mut sliced = Vec::new();
        legacy.read_to_end(&mut sliced)?;
        assert_eq!(sliced, expected[7..]);
        template.validate_sources()?;
        eprintln!(
            "STAGE8005_BKTR_COMPACT records={original_records}->5 read_calls={}->{} exact=true clear_crypto_random_prefix=true",
            read_counts[0], read_counts[1]
        );
        Ok(())
    }

    #[test]
    fn stage8005_compaction_checks_original_bounds_and_large_offsets() -> Result<()> {
        let entry = |virtual_offset, source_offset, from_patch| BktrRelocationEntry {
            virtual_offset,
            source_offset,
            from_patch,
        };
        let boundary = 1u64 << 32;
        let mut large = BktrRelocationTable {
            virtual_size: boundary + 32,
            entries: vec![
                entry(0, 16, false),
                entry(boundary - 1, boundary + 15, false),
                entry(boundary + 1, boundary + 17, false),
            ],
        };
        validate_and_compact_relocations(&mut large, boundary + 48, 0)?;
        assert_eq!(large.virtual_size, boundary + 32);
        assert_eq!(large.entries, vec![entry(0, 16, false)]);
        for (size, entries, base_limit, patch_limit) in [
            (16, vec![], 16, 16),
            (16, vec![entry(1, 0, false)], 16, 16),
            (16, vec![entry(0, 0, false), entry(0, 0, false)], 16, 16),
            (16, vec![entry(0, 0, false), entry(16, 16, false)], 32, 32),
            (16, vec![entry(0, 0, false), entry(8, 8, false)], 15, 16),
            (16, vec![entry(0, 0, true), entry(8, 8, true)], 16, 15),
            (16, vec![entry(0, 0, false)], 0, 16),
            (16, vec![entry(0, u64::MAX - 8, false)], u64::MAX, 16),
        ] {
            let mut invalid = BktrRelocationTable {
                virtual_size: size,
                entries,
            };
            let before = invalid.entries.clone();
            assert!(
                validate_and_compact_relocations(&mut invalid, base_limit, patch_limit).is_err()
            );
            assert_eq!(
                invalid.entries, before,
                "invalid records were compacted before validation"
            );
        }
        Ok(())
    }
}
