//! Full-digest validation for NCZ reconstruction in private output stages.
//! A CNMT content record provides an independent expected digest, not proof
//! of a retail signature. Without that record, only standard decoding is
//! performed: no counter guessing or header changes.
use crate::{
    formats::{
        nca::{
            fuse_candidate_hashes, legacy_hash_headers_with_original, match_hash_headers,
            validate_legacy_ticketless_nca_reader_for_hash,
        },
        ncz_stream::{
            recover_legacy_counter_with_hash_headers, recover_legacy_counter_with_verified_hash,
        },
    },
    keys::KeySet,
    ops::{
        cnmt::{CnmtInfo, extract_and_parse_cnmts_best_effort, is_cnmt_container_entry},
        container::{ContainerEntry, list_entries},
    },
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedNca {
    pub hash: [u8; 32],
    pub size: u64,
    pub title_id: Option<String>,
}

pub(crate) type ExpectedNcas = HashMap<String, ExpectedNca>;

pub(crate) fn expected_ncas(cnmts: &[CnmtInfo]) -> Result<ExpectedNcas> {
    let mut expected = ExpectedNcas::new();
    for cnmt in cnmts {
        for content in &cnmt.contents {
            // Never use an absent/placeholder digest to select a variant.
            if content.hash == [0; 32] || content.size == 0 {
                continue;
            }
            let name = format!("{}.nca", content.nca_id.to_ascii_lowercase());
            let candidate = ExpectedNca {
                hash: content.hash,
                size: content.size,
                title_id: Some(cnmt.title_id.clone()),
            };
            if let Some(prior) = expected.get_mut(&name) {
                ensure!(
                    prior.hash == candidate.hash && prior.size == candidate.size,
                    "Conflicting CNMT digest or size: {name}"
                );
                // Shared content can be verified byte-for-byte regardless
                // of its title, but do not guess an ambiguous virtual header.
                if prior.title_id != candidate.title_id {
                    prior.title_id = None;
                }
            } else {
                expected.insert(name, candidate);
            }
        }
    }
    Ok(expected)
}

pub(crate) fn discover_expected_ncas(
    input: &Path,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(String),
) -> Result<ExpectedNcas> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let entries = list_entries(input, false)?;
    let meta_count = entries
        .iter()
        .filter(|e| is_cnmt_container_entry(&e.name))
        .count();
    // An NSZ/XCZ may contain only raw NCAs. Its metadata still supplies
    // independent digests; the absence of an NCZ must not bypass them.
    // Containers without metadata need neither keys nor a scratch folder.
    if meta_count == 0 {
        return Ok(ExpectedNcas::new());
    }
    let stage = crate::workspace::temp_workspace("nsrp_ncz_integrity_")?;
    match extract_and_parse_cnmts_best_effort(
        input,
        &entries,
        stage.path(),
        hactool,
        prod_keys,
        cancel,
        &mut |entry, reason| log(format!("Skipped CNMT {}: {reason}", entry.name)),
    ) {
        Ok(cnmts) => {
            if cnmts.len() != meta_count || cnmts.is_empty() {
                log(format!(
                    "NCZ CNMT coverage: {}/{}; entries without a known digest use standard decoding only",
                    cnmts.len(),
                    meta_count
                ));
            }
            expected_ncas(&cnmts)
        }
        Err(_) => {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            log("NCZ CNMT verification unavailable; standard decoding only".to_owned());
            Ok(ExpectedNcas::new())
        }
    }
}

/// Copy an unchanged NCA or auxiliary member directly to a private output.
/// Hash during the copy, not in another full read. A historical header is
/// only compared against the written bytes when the exact digest fails.
pub(crate) fn copy_raw_member_verified<R: Read + Seek, W: Read + Write + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    out: &mut BufWriter<W>,
    expected: Option<&ExpectedNca>,
    keys: Option<&KeySet>,
    scratch: &mut [u8],
    cancel: &AtomicBool,
) -> Result<Option<NczVerification>> {
    copy_raw_member_verified_with_progress(
        reader,
        offset,
        size,
        out,
        expected,
        keys,
        scratch,
        cancel,
        &mut |_, _| {},
    )
}

/// The unchanged-container path reports large raw copies incrementally,
/// including cancellation requested from its progress callback.
pub(crate) fn copy_raw_member_verified_with_progress<R: Read + Seek, W: Read + Write + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    out: &mut BufWriter<W>,
    expected: Option<&ExpectedNca>,
    keys: Option<&KeySet>,
    scratch: &mut [u8],
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Option<NczVerification>> {
    ensure!(!scratch.is_empty(), "Empty copy buffer");
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    if let Some(record) = expected {
        crate::integrity::require_match(
            record.size == size && record.hash != [0; 32],
            "Raw content size or digest is invalid",
        )?;
    }
    let start = out.stream_position()?;
    reader.seek(SeekFrom::Start(offset))?;
    let mut digest = expected.map(|_| Sha256::new());
    let mut left = size;
    while left != 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = left.min(scratch.len() as u64) as usize;
        crate::cancel_io::CancelIo::new(&mut *reader, cancel).read_exact(&mut scratch[..n])?;
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        if let Some(hash) = &mut digest {
            hash.update(&scratch[..n]);
        }
        crate::cancel_io::CancelIo::new(&mut *out, cancel).write_all(&scratch[..n])?;
        left -= n as u64;
        progress(size - left, size);
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let (Some(record), Some(hash)) = (expected, digest) else {
        return Ok(None);
    };
    if hash.finalize().as_slice() == record.hash {
        return Ok(Some(NczVerification::Exact));
    }
    if let (Some(keys), Some(title)) = (keys, record.title_id.as_deref())
        && keys.prod_key("header_key").is_some()
    {
        out.flush()?;
        let end = out.stream_position()?;
        let matched = validate_legacy_ticketless_nca_reader_for_hash(
            out.get_mut(),
            start,
            size,
            title,
            &record.hash,
            keys,
            cancel,
        );
        out.seek(SeekFrom::Start(end))?;
        if matched.unwrap_or(false) {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            return Ok(Some(NczVerification::HistoricalHeader));
        }
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    crate::integrity::require_match(false, "Raw NCA SHA256 does not match CNMT").map(|()| None)
}

/// Bound cached NCZ preflight metadata independently of package size.
/// Oversized tables are validated and discarded, then reparsed on demand.
/// Keep only the first 64 fitting entries and at most 2 MiB of metadata.
pub(crate) fn nsz_preflight_budget(available: usize) -> usize {
    (available / 128).min(2 * 1024 * 1024)
}

pub(crate) struct NczPreflightCache {
    records: std::collections::VecDeque<(usize, crate::formats::ncz_stream::PreparedNczRegion)>,
    remaining: usize,
}
impl NczPreflightCache {
    pub(crate) fn new(available: usize) -> Self {
        Self {
            records: std::collections::VecDeque::new(),
            remaining: nsz_preflight_budget(available),
        }
    }
    pub(crate) fn retain(
        &mut self,
        index: usize,
        prepared: crate::formats::ncz_stream::PreparedNczRegion,
    ) {
        let cost = prepared.metadata_bytes();
        if self.records.len() < 64 && cost <= self.remaining {
            self.remaining -= cost;
            self.records.push_back((index, prepared));
        }
    }
    #[cfg(test)]
    pub(crate) fn remaining(&self) -> usize {
        self.remaining
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.records.len()
    }

    #[cfg(test)]
    pub(crate) fn retained_bytes(&self) -> usize {
        self.records.iter().map(|(_, p)| p.metadata_bytes()).sum()
    }

    pub(crate) fn take(
        &mut self,
        index: usize,
    ) -> Option<crate::formats::ncz_stream::PreparedNczRegion> {
        if self.records.front().is_some_and(|record| record.0 == index) {
            self.records.pop_front().map(|record| record.1)
        } else {
            None
        }
    }
}

/// Validate a decoded member's full length without allocating its payload.
pub(crate) fn planned_decoded_size<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    encoded_size: u64,
    is_ncz: bool,
    expected: Option<&ExpectedNca>,
    cancel: &AtomicBool,
) -> Result<u64> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    if !is_ncz {
        if let Some(record) = expected {
            crate::integrity::require_match(
                record.size == encoded_size && record.hash != [0; 32],
                "Raw content size or digest differs from CNMT",
            )?;
        }
        return Ok(encoded_size);
    }
    Ok(prepare_verified_ncz_region(reader, offset, encoded_size, expected, cancel)?.size())
}

/// Preflight a stable NCZ source once, including the available CNMT size
/// and digest. A caller can retain this metadata for its ordered decode.
pub(crate) fn prepare_verified_ncz_region<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    encoded_size: u64,
    expected: Option<&ExpectedNca>,
    cancel: &AtomicBool,
) -> Result<crate::formats::ncz_stream::PreparedNczRegion> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let prepared = crate::formats::ncz_stream::prepare_ncz_region_with_cancel(
        reader,
        offset,
        encoded_size,
        cancel,
    )?;
    if let Some(record) = expected {
        crate::integrity::require_match(
            record.size == prepared.size() && record.hash != [0; 32],
            "NCZ decoded size or digest differs from CNMT",
        )?;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(prepared)
}

// Never reserve a full 2 MiB copy buffer for a small control or metadata
// member. A one-byte capacity keeps zero-sized auxiliary copies valid.
fn materialization_buffer_size(size: u64) -> usize {
    size.clamp(1, 2 * 1024 * 1024) as usize
}

/// Reconstruct a single entry into a private file on the output volume.
/// If metadata supplies an expected digest, verify it before publication;
/// unknown entries retain standard decoding. Raw entries are copied without
/// changing their content. All failures leave the previous output intact.
pub(crate) fn materialize_entry_verified(
    input: &Path,
    entry: &ContainerEntry,
    output: &Path,
    expected: Option<&ExpectedNca>,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
) -> Result<Option<NczVerification>> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let is_ncz = entry.name.to_ascii_lowercase().ends_with(".ncz");
    ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "Materialization output aliases source"
    );
    let file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let mut reader = BufReader::with_capacity(materialization_buffer_size(entry.size), file);
    ensure!(
        entry
            .offset
            .checked_add(entry.size)
            .is_some_and(|end| end <= stamp.length),
        "Materialization exceeds source bounds"
    );
    let prepared = is_ncz
        .then(|| {
            crate::formats::ncz_stream::prepare_ncz_region_with_cancel(
                &mut reader,
                entry.offset,
                entry.size,
                cancel,
            )
        })
        .transpose()?;
    let size = prepared.as_ref().map_or(entry.size, |p| p.size());
    if let Some(record) = expected {
        crate::integrity::require_match(
            record.size == size && record.hash != [0; 32],
            "Materialization size or digest differs from CNMT",
        )?;
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    crate::disk_space::ensure_disk_space(parent, size)?;
    let mut stage = tempfile::Builder::new()
        .prefix("nsrp_materialize_")
        .tempfile_in(parent)?;
    let result = if let Some(prepared) = prepared {
        // A zero-capacity BufWriter retains the direct-write policy for
        // large block NCZs while sharing the same authenticated writer.
        let capacity = if prepared.prefer_direct_materialization() {
            0
        } else {
            materialization_buffer_size(size)
        };
        let mut out = BufWriter::with_capacity(capacity, stage.as_file_mut());
        let (written, verification) = restore_verified_ncz_to_stage(
            &mut reader,
            prepared,
            &mut out,
            expected,
            keys,
            cancel,
            |_, _| {},
        )?;
        out.flush()?;
        drop(out);
        ensure!(
            written == size && stage.as_file().metadata()?.len() == size,
            "NCZ materialized length mismatch"
        );
        verification
    } else {
        // Raw members are verified against available CNMT digests too.
        // Preserve historical header compatibility through the existing
        // exact/legacy verifier, not a separate unverified copy route.
        let capacity = materialization_buffer_size(size);
        let mut out = BufWriter::with_capacity(capacity, stage.reopen()?);
        let mut scratch = crate::memory_budget::try_zeroed::<u8>(capacity)?;
        let result = copy_raw_member_verified(
            &mut reader,
            entry.offset,
            size,
            &mut out,
            expected,
            keys,
            &mut scratch,
            cancel,
        )?;
        out.flush()?;
        result
    };
    ensure!(
        stage.as_file().metadata()?.len() == size,
        "Materialized length mismatch"
    );
    crate::atomic_file::check_stable_input(input, reader.get_ref(), &stamp)?;
    stage.as_file().sync_all()?;
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    stage
        .persist(output)
        .map_err(|err| err.error)
        .context("NCZ atomic materialization failed")?;
    Ok(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NczVerification {
    Exact,
    HistoricalHeader,
    CounterRecovered,
}

/// Read-only NCZ preflight: hash the reconstructed bytes as they stream
/// out of the decoder. Only the encrypted NCA header and a bounded number
/// of SHA-256 states are retained. Historical candidates are hash-only;
/// counter recovery still requires the existing private read/write stage.
struct StreamingNcaDigest<'a> {
    expected: &'a ExpectedNca,
    keys: Option<&'a KeySet>,
    cancel: &'a AtomicBool,
    hashes: Vec<Sha256>,
    pool: Option<&'static rayon::ThreadPool>,
    header: [u8; crate::formats::nca::NCA_XTS_HEADER_SIZE],
    written: u64,
}

impl<'a> StreamingNcaDigest<'a> {
    fn new(expected: &'a ExpectedNca, keys: Option<&'a KeySet>, cancel: &'a AtomicBool) -> Self {
        Self {
            expected,
            keys,
            cancel,
            hashes: vec![Sha256::new()],
            pool: None,
            header: [0; crate::formats::nca::NCA_XTS_HEADER_SIZE],
            written: 0,
        }
    }

    fn finish(self) -> Result<Option<NczVerification>> {
        crate::cancel_io::check(self.cancel)?;
        crate::integrity::require_match(
            self.written == self.expected.size && self.expected.hash != [0; 32],
            "NCZ streamed size or digest differs from CNMT",
        )?;
        let mut hashes = self.hashes.into_iter();
        if hashes
            .next()
            .context("Missing exact NCZ digest")?
            .finalize()
            .as_slice()
            == self.expected.hash
        {
            return Ok(Some(NczVerification::Exact));
        }
        Ok(hashes
            .any(|hash| hash.finalize().as_slice() == self.expected.hash)
            .then_some(NczVerification::HistoricalHeader))
    }
}

impl Write for StreamingNcaDigest<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        use std::io::{Error, ErrorKind};
        if self.cancel.load(Ordering::Relaxed) {
            return Err(Error::other("NCZ preflight cancelled"));
        }
        let end = self
            .written
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= self.expected.size)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "NCZ preflight extent exceeded"))?;
        let mut body = bytes;
        if self.written < self.header.len() as u64 {
            let start = self.written as usize;
            let n = (self.header.len() - start).min(bytes.len());
            self.header[start..start + n].copy_from_slice(&bytes[..n]);
            self.hashes[0].update(&bytes[..n]);
            body = &bytes[n..];
            if start + n == self.header.len()
                && let (Some(keys), Some(title)) = (self.keys, self.expected.title_id.as_deref())
                && keys.prod_key("header_key").is_some()
            {
                // This helper reads only the fixed encrypted header. It
                // has the same historical candidate policy as raw/staged
                // verification; unusable keys still permit exact matching.
                let headers = crate::formats::nca::legacy_hash_headers(
                    &mut std::io::Cursor::new(&self.header),
                    0,
                    self.expected.size,
                    title,
                    keys,
                )
                .unwrap_or_default();
                self.hashes.extend(headers.into_iter().map(|header| {
                    let mut hash = Sha256::new();
                    hash.update(header);
                    hash
                }));
                // Reuse the bounded candidate pool for large bodies. Small
                // decoder chunks stay inline; no pool per package/member.
                self.pool = crate::formats::nca::candidate_pool_for_body(
                    self.expected.size - self.header.len() as u64,
                    self.hashes.len(),
                    256 * 1024,
                );
            }
        }
        crate::formats::nca::update_candidate_hashes(&mut self.hashes, body, self.pool);
        self.written = end;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Hash precisely the bytes accepted by the private output writer. A
/// short write contributes only its accepted prefix; an I/O or digest
/// failure aborts the whole transaction. No whole-body buffer is retained.
struct VerifiedNczWriter<'a, 'b, W> {
    out: &'a mut W,
    digest: StreamingNcaDigest<'b>,
}

impl<W: Write> Write for VerifiedNczWriter<'_, '_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.out.write(bytes)?;
        if written > bytes.len() {
            return Err(std::io::Error::other("Invalid NCZ output write length"));
        }
        self.digest.write_all(&bytes[..written])?;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Reconstruct and authenticate in a single bounded write pass. Exact and
/// historical matches avoid rereading the private output. Preserve the
/// complete disk-backed hash/counter recovery on an unmatched digest; it
/// alone may repair the private stage. Flush and check the extent before
/// accepting either type of streamed proof, as in the previous readback.
/// The source and output must be the same validated, private handles used
/// by the caller's transactional container writer.
pub(crate) fn restore_verified_ncz_to_stage<R, W, F>(
    reader: &mut R,
    prepared: crate::formats::ncz_stream::PreparedNczRegion,
    out: &mut BufWriter<W>,
    expected: Option<&ExpectedNca>,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
    progress: F,
) -> Result<(u64, Option<NczVerification>)>
where
    R: Read + Seek,
    W: Read + Write + Seek + std::borrow::BorrowMut<File>,
    F: FnMut(u64, u64),
{
    use crate::formats::ncz_stream::restore_prepared_ncz_region;
    let Some(record) = expected else {
        let written = restore_prepared_ncz_region(reader, prepared, out, cancel, progress)?;
        return Ok((written, None));
    };
    crate::cancel_io::check(cancel)?;
    crate::integrity::require_match(
        prepared.size() == record.size && record.hash != [0; 32],
        "NCZ decoded size or digest differs from CNMT",
    )?;
    let (base, encoded_size) = prepared.encoded_region();
    let start = out.stream_position()?;
    let (written, matched) = {
        let mut writer = VerifiedNczWriter {
            out,
            digest: StreamingNcaDigest::new(record, keys, cancel),
        };
        let written = restore_prepared_ncz_region(reader, prepared, &mut writer, cancel, progress)?;
        writer.flush()?;
        (written, writer.digest.finish()?)
    };
    ensure!(
        written == record.size,
        "NCZ decoded length differs from preflight"
    );
    let end = start
        .checked_add(written)
        .context("NCZ output extent overflow")?;
    let stage = std::borrow::BorrowMut::borrow_mut(out.get_mut());
    ensure!(
        stage.stream_position()? == end && stage.metadata()?.len() >= end,
        "NCZ decoded region exceeds private stage"
    );
    crate::cancel_io::check(cancel)?;
    let verified = match matched {
        Some(verified) => verified,
        None => verify_decoded_ncz(
            reader,
            base,
            encoded_size,
            stage,
            start,
            written,
            record,
            keys,
            cancel,
        )?,
    };
    crate::cancel_io::check(cancel)?;
    Ok((written, Some(verified)))
}

/// No output bytes are published here. A digest mismatch returns None so
/// callers can retain the existing disk-backed repair/rejection path.
pub(crate) fn verify_prepared_ncz_readonly<R: Read + Seek>(
    reader: &mut R,
    prepared: crate::formats::ncz_stream::PreparedNczRegion,
    expected: &ExpectedNca,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
) -> Result<Option<NczVerification>> {
    crate::cancel_io::check(cancel)?;
    crate::integrity::require_match(
        prepared.size() == expected.size && expected.hash != [0; 32],
        "NCZ decoded size or digest differs from CNMT",
    )?;
    let mut digest = StreamingNcaDigest::new(expected, keys, cancel);
    let written = crate::formats::ncz_stream::restore_prepared_ncz_region(
        reader,
        prepared,
        &mut digest,
        cancel,
        |_, _| {},
    )?;
    ensure!(written == expected.size, "NCZ preflight length mismatch");
    digest.finish()
}

/// Verify a raw region which is contained in an opaque partition. It will
/// be copied later, under the same stable source handle, without rewriting
/// its bytes. No temporary payload is needed just to check its digest.
pub(crate) fn verify_raw_member_region<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    expected: &ExpectedNca,
    keys: Option<&KeySet>,
    scratch: &mut [u8],
    cancel: &AtomicBool,
) -> Result<NczVerification> {
    ensure!(!scratch.is_empty(), "Empty raw verification buffer");
    crate::integrity::require_match(
        size == expected.size && expected.hash != [0; 32],
        "Raw content size or digest is invalid",
    )?;
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    offset
        .checked_add(size)
        .context("Raw verification extent overflow")?;
    let mut reader = crate::cancel_io::CancelIo::new(reader, cancel);
    reader.seek(SeekFrom::Start(offset))?;
    let mut digest = Sha256::new();
    let mut left = size;
    while left != 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = left.min(scratch.len() as u64) as usize;
        reader.read_exact(&mut scratch[..n])?;
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        digest.update(&scratch[..n]);
        left -= n as u64;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    if digest.finalize().as_slice() == expected.hash {
        return Ok(NczVerification::Exact);
    }
    if let (Some(keys), Some(title)) = (keys, expected.title_id.as_deref())
        && keys.prod_key("header_key").is_some()
        && validate_legacy_ticketless_nca_reader_for_hash(
            &mut reader,
            offset,
            size,
            title,
            &expected.hash,
            keys,
            cancel,
        )
        .unwrap_or(false)
    {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        return Ok(NczVerification::HistoricalHeader);
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    crate::integrity::require_match(false, "Raw NCA SHA256 does not match CNMT")?;
    unreachable!("require_match(false) always returns an error")
}

// A larger immutable body batch amortizes scheduling of independent
// historical header digests. Keep the established 1 MiB path on small
// members, exact-only verification and limited available memory.
fn decoded_hash_scratch_size(size: u64, fused: bool, available: usize) -> usize {
    let cap = if fused && size >= 64 * 1024 * 1024 && available >= 128 * 1024 * 1024 {
        4 * 1024 * 1024
    } else {
        1024 * 1024
    };
    size.clamp(1, cap) as usize
}

/// Validate a reconstructed entry using its full expected size and digest.
/// Caller owns the temporary output and must discard it on error.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_decoded_ncz<R: Read + Seek>(
    encoded: &mut R,
    encoded_base: u64,
    encoded_size: u64,
    stage: &mut File,
    start: u64,
    size: u64,
    expected: &ExpectedNca,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
) -> Result<NczVerification> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    crate::integrity::require_match(size == expected.size, "NCZ decoded size differs from CNMT")?;
    crate::integrity::require_match(expected.hash != [0; 32], "NCZ expected digest is absent")?;
    let stage_len = stage.metadata()?.len();
    ensure!(
        start.checked_add(size).is_some_and(|end| end <= stage_len),
        "NCZ decoded region exceeds private stage"
    );
    let position = stage.stream_position()?;
    let result = (|| -> Result<NczVerification> {
        use std::time::{Duration, Instant};
        let trace = std::env::var_os("NSRP_STAGE14_PROFILE").is_some();
        // Historical alternatives are read-only hashes of the same body.
        // Derive them from the actual staged header before the full scan.
        // If the header is not recognizable or keys are absent, exact
        // verification remains sufficient and does not require decryption.
        let (original, mut headers) = if let (Some(keys), Some(title_id)) =
            (keys, expected.title_id.as_deref())
            && keys.prod_key("header_key").is_some()
        {
            legacy_hash_headers_with_original(stage, start, size, title_id, keys)
                .unwrap_or_default()
                .unwrap_or_default()
        } else {
            (Vec::new(), Vec::new())
        };
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let fused = !headers.is_empty() && fuse_candidate_hashes(size);
        let mut buf = crate::memory_budget::try_zeroed::<u8>(decoded_hash_scratch_size(
            size,
            fused,
            crate::memory_budget::available_memory_bytes(),
        ))?;
        if fused {
            headers.insert(0, original);
            let matched = match_hash_headers(
                stage,
                start,
                size,
                &headers,
                &expected.hash,
                cancel,
                &mut buf,
            )?;
            headers.remove(0);
            match matched {
                Some(0) => return Ok(NczVerification::Exact),
                Some(_) => return Ok(NczVerification::HistoricalHeader),
                None => {}
            }
        } else {
            let mut stage_reader = crate::cancel_io::CancelIo::new(&mut *stage, cancel);
            stage_reader.seek(SeekFrom::Start(start))?;
            let mut hash = Sha256::new();
            let (mut read_time, mut hash_time) = (Duration::ZERO, Duration::ZERO);
            let mut left = size;
            while left > 0 {
                ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
                let count = left.min(buf.len() as u64) as usize;
                let started = trace.then(Instant::now);
                stage_reader.read_exact(&mut buf[..count])?;
                ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
                if let Some(started) = started {
                    read_time += started.elapsed();
                }
                let started = trace.then(Instant::now);
                hash.update(&buf[..count]);
                if let Some(started) = started {
                    hash_time += started.elapsed();
                }
                left -= count as u64;
            }
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let exact = hash.finalize().as_slice() == expected.hash;
            if trace {
                eprintln!(
                    "STAGE4358_NCZ_EXACT_HASH_PROFILE bytes={size} read_ms={} hash_ms={} exact={exact}",
                    read_time.as_millis(),
                    hash_time.as_millis()
                );
            }
            if exact {
                return Ok(NczVerification::Exact);
            }
            if match_hash_headers(
                stage,
                start,
                size,
                &headers,
                &expected.hash,
                cancel,
                &mut buf,
            )?
            .is_some()
            {
                return Ok(NczVerification::HistoricalHeader);
            }
        }
        // Keep the same historical candidates for the hash-gated counter
        // fallback; none of the speculative hashes can modify the stage.
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let recovered = if headers.is_empty() {
            recover_legacy_counter_with_verified_hash(
                encoded,
                encoded_base,
                encoded_size,
                stage,
                start,
                size,
                &expected.hash,
                cancel,
            )?
        } else {
            recover_legacy_counter_with_hash_headers(
                encoded,
                encoded_base,
                encoded_size,
                stage,
                start,
                size,
                &expected.hash,
                &headers,
                cancel,
            )?
        };
        crate::integrity::require_match(
            recovered,
            "NCZ reconstruction SHA256 does not match CNMT",
        )?;
        Ok(NczVerification::CounterRecovered)
    })();
    stage
        .seek(SeekFrom::Start(position))
        .context("NCZ stage cursor restore failed")?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::nca::NCA_XTS_HEADER_SIZE;
    use crate::{
        formats::{hfs0, pfs0::Pfs0Index},
        ops::{
            cnmt::{CnmtContent, ContentMetaType},
            compress::{decompress_nsz, decompress_nsz_repaired},
            extract::{ExtractOptions, extract},
            xcz::decompress_xcz_repaired,
        },
    };
    use std::fs;

    #[test]
    fn stage5610_decoded_hash_scratch_is_bounded_by_workload_and_headroom() {
        const MIB: usize = 1024 * 1024;
        for (size, fused, available, expected) in [
            (0, false, usize::MAX, 1),
            (123, true, usize::MAX, 123),
            (64 * MIB as u64 - 1, true, usize::MAX, MIB),
            (64 * MIB as u64, false, usize::MAX, MIB),
            (64 * MIB as u64, true, 128 * MIB - 1, MIB),
            (64 * MIB as u64, true, 128 * MIB, 4 * MIB),
            (u64::MAX, true, usize::MAX, 4 * MIB),
        ] {
            assert_eq!(decoded_hash_scratch_size(size, fused, available), expected);
        }
    }

    #[test]
    fn stage4820_combined_exact_and_historical_stage_verification() -> Result<()> {
        use std::io::Cursor;
        let title_id = "01006d901dbc6800";
        let mut keys = KeySet {
            prod: HashMap::new(),
            title: HashMap::new(),
        };
        keys.prod.insert("header_key".into(), (0..32u8).collect());
        let key = keys.prod_key("header_key").unwrap();
        let mut plain = vec![0u8; NCA_XTS_HEADER_SIZE];
        plain[0x200..0x204].copy_from_slice(b"NCA3");
        plain[0x206] = 1;
        plain[0x300..0x340].fill(0x44);
        let mut original = plain.clone();
        crate::crypto::nca_xts_transform(&mut original, key, true)?;
        let mut retail = plain;
        retail[0x230..0x238].copy_from_slice(&hex::decode(title_id)?);
        retail[0x23f] = 1;
        retail[0x300..0x340].fill(0);
        crate::crypto::nca_xts_transform(&mut retail, key, true)?;
        let body: Vec<u8> = (0..(8 * 1024 * 1024 + 13))
            .map(|i| ((i * 17 + i / 257) % 251) as u8)
            .collect();
        let digest = |header: &[u8]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(header);
            h.update(&body);
            h.finalize().into()
        };
        let prefix = [0xa5u8; 37];
        let mut stage = tempfile::tempfile()?;
        stage.write_all(&prefix)?;
        stage.write_all(&original)?;
        stage.write_all(&body)?;
        stage.write_all(b"unrelated member suffix")?;
        stage.flush()?;
        let size = (NCA_XTS_HEADER_SIZE + body.len()) as u64;
        let mut record = ExpectedNca {
            hash: digest(&original),
            size,
            title_id: Some(title_id.into()),
        };
        let mut encoded = Cursor::new(Vec::<u8>::new());
        for (hash, result) in [
            (digest(&original), NczVerification::Exact),
            (digest(&retail), NczVerification::HistoricalHeader),
        ] {
            record.hash = hash;
            stage.seek(SeekFrom::Start(17))?;
            assert_eq!(
                verify_decoded_ncz(
                    &mut encoded,
                    0,
                    0,
                    &mut stage,
                    prefix.len() as u64,
                    size,
                    &record,
                    Some(&keys),
                    &AtomicBool::new(false)
                )?,
                result
            );
            assert_eq!(stage.stream_position()?, 17);
        }
        // Bad digest cannot be accepted merely because a historical header
        // can be derived; the independent counter recovery must also fail.
        record.hash = [0x7f; 32];
        assert!(
            verify_decoded_ncz(
                &mut encoded,
                0,
                0,
                &mut stage,
                prefix.len() as u64,
                size,
                &record,
                Some(&keys),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(stage.stream_position()?, 17);
        assert!(
            verify_decoded_ncz(
                &mut encoded,
                0,
                0,
                &mut stage,
                prefix.len() as u64,
                size,
                &record,
                Some(&keys),
                &AtomicBool::new(true)
            )
            .is_err()
        );
        stage.seek(SeekFrom::Start(0))?;
        let mut actual = Vec::new();
        stage.read_to_end(&mut actual)?;
        let mut expected = prefix.to_vec();
        expected.extend_from_slice(&original);
        expected.extend_from_slice(&body);
        expected.extend_from_slice(b"unrelated member suffix");
        assert_eq!(actual, expected);
        record.hash = digest(&retail);
        let mut copied = tempfile::tempfile()?;
        copied.write_all(&prefix)?;
        {
            let mut direct = BufWriter::with_capacity(0, &mut copied);
            assert_eq!(direct.capacity(), 0);
            assert_eq!(
                copy_raw_member_verified(
                    &mut Cursor::new(&expected),
                    prefix.len() as u64,
                    size,
                    &mut direct,
                    Some(&record),
                    Some(&keys),
                    &mut [0u8; 64 * 1024],
                    &AtomicBool::new(false),
                )?,
                Some(NczVerification::HistoricalHeader)
            );
            assert_eq!(direct.stream_position()?, prefix.len() as u64 + size);
            direct.write_all(b"unrelated member suffix")?;
            direct.flush()?;
        }
        copied.seek(SeekFrom::Start(0))?;
        let mut copied_bytes = Vec::new();
        copied.read_to_end(&mut copied_bytes)?;
        assert_eq!(copied_bytes, expected);
        Ok(())
    }

    #[test]
    fn stage11019_streamed_ncz_digest_matches_exact_and_historical_headers() -> Result<()> {
        use std::io::{Cursor, Write};
        let title_id = "01006d901dbc6800";
        let mut keys = KeySet {
            prod: HashMap::new(),
            title: HashMap::new(),
        };
        keys.prod.insert("header_key".into(), (0..32u8).collect());
        let key = keys.prod_key("header_key").unwrap();
        let mut plain = vec![0u8; NCA_XTS_HEADER_SIZE];
        plain[0x200..0x204].copy_from_slice(b"NCA3");
        plain[0x206] = 1;
        plain[0x300..0x340].fill(0x44);
        let mut original = plain.clone();
        crate::crypto::nca_xts_transform(&mut original, key, true)?;
        let mut retail = plain;
        retail[0x230..0x238].copy_from_slice(&hex::decode(title_id)?);
        retail[0x23f] = 1;
        retail[0x300..0x340].fill(0);
        crate::crypto::nca_xts_transform(&mut retail, key, true)?;
        let body: Vec<u8> = (0..(128 * 1024 + 17))
            .map(|i| ((i * 17 + i / 257) % 251) as u8)
            .collect();
        let digest = |header: &[u8]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(header);
            h.update(&body);
            h.finalize().into()
        };
        let mut input = original.clone();
        input.extend_from_slice(&body);
        let cancel = AtomicBool::new(false);
        let size = input.len() as u64;
        for (hash, expect) in [
            (digest(&original), Some(NczVerification::Exact)),
            (digest(&retail), Some(NczVerification::HistoricalHeader)),
            ([0x7f; 32], None),
        ] {
            let record = ExpectedNca {
                hash,
                size,
                title_id: Some(title_id.into()),
            };
            for chunk in [1, 1013, NCA_XTS_HEADER_SIZE, 65536] {
                let mut writer = StreamingNcaDigest::new(&record, Some(&keys), &cancel);
                for bytes in input.chunks(chunk) {
                    writer.write_all(bytes)?;
                }
                assert_eq!(writer.finish()?, expect);
            }
        }
        // Run the same historical comparison through an actual NCZ decoder.
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        let encoded = build_streaming(
            &input[..NCZ_HEADER_SIZE],
            &input[NCZ_HEADER_SIZE..],
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: size - NCZ_HEADER_SIZE as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            3,
        )?;
        let record = ExpectedNca {
            hash: digest(&retail),
            size,
            title_id: Some(title_id.into()),
        };
        let mut reader = Cursor::new(&encoded);
        let prepared = crate::formats::ncz_stream::prepare_ncz_region_with_cancel(
            &mut reader,
            0,
            encoded.len() as u64,
            &cancel,
        )?;
        assert_eq!(
            verify_prepared_ncz_readonly(&mut reader, prepared, &record, Some(&keys), &cancel)?,
            Some(NczVerification::HistoricalHeader)
        );
        // The shared private-stage writer must preserve both surrounding
        // regions, return the exact same authentication decision as the
        // read-only path, and never rewrite historical headers itself.
        for capacity in [0, 8192] {
            for (hash, expect) in [
                (digest(&original), Some(NczVerification::Exact)),
                (digest(&retail), Some(NczVerification::HistoricalHeader)),
            ] {
                let record = ExpectedNca {
                    hash,
                    size,
                    title_id: Some(title_id.into()),
                };
                let prefix = b"unchanged prefix";
                let suffix = b"unchanged suffix";
                let mut stage = tempfile::tempfile()?;
                stage.write_all(prefix)?;
                stage.write_all(&vec![0; size as usize])?;
                stage.write_all(suffix)?;
                stage.seek(SeekFrom::Start(prefix.len() as u64))?;
                let mut out = BufWriter::with_capacity(capacity, stage);
                let prepared = prepare_verified_ncz_region(
                    &mut reader,
                    0,
                    encoded.len() as u64,
                    Some(&record),
                    &cancel,
                )?;
                assert_eq!(
                    restore_verified_ncz_to_stage(
                        &mut reader,
                        prepared,
                        &mut out,
                        Some(&record),
                        Some(&keys),
                        &cancel,
                        |_, _| {}
                    )?,
                    (size, expect)
                );
                assert_eq!(out.stream_position()?, prefix.len() as u64 + size);
                out.seek(SeekFrom::Start(0))?;
                let mut got = Vec::new();
                out.get_mut().read_to_end(&mut got)?;
                assert_eq!(
                    got,
                    [prefix.as_slice(), input.as_slice(), suffix.as_slice()].concat()
                );
            }
        }
        // A mismatch must still run the old fail-closed repair verifier;
        // cancellation before or during decoding must not return a proof.
        let invalid = ExpectedNca {
            hash: [0x7f; 32],
            size,
            title_id: Some(title_id.into()),
        };
        let mut out = BufWriter::new(tempfile::tempfile()?);
        let prepared = prepare_verified_ncz_region(
            &mut reader,
            0,
            encoded.len() as u64,
            Some(&invalid),
            &cancel,
        )?;
        assert!(
            restore_verified_ncz_to_stage(
                &mut reader,
                prepared,
                &mut out,
                Some(&invalid),
                Some(&keys),
                &cancel,
                |_, _| {}
            )
            .is_err()
        );
        let mut out = BufWriter::new(tempfile::tempfile()?);
        let prepared = prepare_verified_ncz_region(
            &mut reader,
            0,
            encoded.len() as u64,
            Some(&record),
            &cancel,
        )?;
        assert!(
            restore_verified_ncz_to_stage(
                &mut reader,
                prepared,
                &mut out,
                Some(&record),
                Some(&keys),
                &cancel,
                |_, _| cancel.store(true, Ordering::Relaxed)
            )
            .is_err()
        );
        cancel.store(false, Ordering::Relaxed);
        let mut writer = StreamingNcaDigest::new(&record, None, &cancel);
        writer.write_all(&input)?;
        assert_eq!(writer.finish()?, None);
        let mut writer = StreamingNcaDigest::new(&record, Some(&keys), &cancel);
        writer.write_all(&input[..10])?;
        assert!(writer.finish().is_err());
        let mut writer = StreamingNcaDigest::new(&record, Some(&keys), &cancel);
        writer.write_all(&input)?;
        assert!(writer.write_all(&[0]).is_err());
        cancel.store(true, Ordering::Relaxed);
        assert!(writer.write(&[]).is_err());
        assert!(writer.finish().is_err());
        Ok(())
    }

    #[test]
    fn stage11031_digest_writer_counts_only_successful_short_writes() -> Result<()> {
        struct ShortWriter {
            bytes: Vec<u8>,
            limit: usize,
        }
        impl Write for ShortWriter {
            fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
                let n = input.len().min(self.limit);
                self.bytes.extend_from_slice(&input[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let bytes = vec![0x42; 16 * 1024 + 17];
        let expected = ExpectedNca {
            hash: Sha256::digest(&bytes).into(),
            size: bytes.len() as u64,
            title_id: None,
        };
        let cancel = AtomicBool::new(false);
        let mut out = ShortWriter {
            bytes: Vec::new(),
            limit: 13,
        };
        let mut writer = VerifiedNczWriter {
            out: &mut out,
            digest: StreamingNcaDigest::new(&expected, None, &cancel),
        };
        writer.write_all(&bytes)?;
        writer.flush()?;
        assert_eq!(writer.digest.finish()?, Some(NczVerification::Exact));
        assert_eq!(out.bytes, bytes);
        let mut out = ShortWriter {
            bytes: Vec::new(),
            limit: 0,
        };
        let mut writer = VerifiedNczWriter {
            out: &mut out,
            digest: StreamingNcaDigest::new(&expected, None, &cancel),
        };
        assert!(writer.write_all(&bytes).is_err());
        assert!(writer.digest.finish().is_err());
        Ok(())
    }

    #[test]
    fn stage11033_independent_legacy_counter_fallback_restores_only_member() -> Result<()> {
        // Independent reference: Python PyCryptodome AES-CTR and Zstandard.
        // Synthetic header 0x5a * 0x4000, key 00..0f, prefix 1020304050607056,
        // 257 plaintext bytes (i*13+i/7)%251, encrypted with the absolute
        // block counter, then decoded using the historical prefix nibble.
        // Neither archive bytes nor expected SHA uses the production codec.
        let mut encoded = vec![0x5a; 0x4000];
        encoded.extend(hex::decode(concat!(
            "4e435a534543544e01000000000000000040000000000000010100000000000003000000000000000000000000000000000102030405060708090a0b0c0d0e0f10203040506070560000000000000000",
            "28b52ffd60010009080097d0ec0b5e9192354c7429100f7e7c9d217101cdf97f49320690cff2a8e85f9fef87e1b94e0585c5cf31458565600a20428698d7c4dd41bef251d1db516f9612901d9dc02bbcd8a229720b28b0449d7d4c13aa8d58a2b43014dd4f8f1808b43e0bf321a92332e0513543b4cc0e4149713df11dc115d4a6251529b74fc0afa7b0f0f7e2cf1e1f7ffb1f788c54b2ce73355d19d19169879ca9d4c92761cc4dcd06ba249d71776351eeb81ab6d7cb6514232b485c95baab7790216157778532e5aa8a47913ce63b1d75e1b82105faa1aa712d821897d14faf636e42c1e03a7e3cf10449523dfb3c5f305a9358f37454068720d0d6324e8722af84270a5b9fc4bcb333",
        ))?);
        let size = 0x4000 + 257;
        let expected = ExpectedNca {
            hash: hex::decode("2ef1dc19b821bcb16587b908806679599277e15c31d78db71c6dc4a975fed5b3")?
                .try_into()
                .expect("fixed SHA length"),
            size,
            title_id: None,
        };
        let cancel = AtomicBool::new(false);
        let mut reader = std::io::Cursor::new(&encoded);
        let prepare = |reader: &mut std::io::Cursor<&Vec<u8>>| {
            prepare_verified_ncz_region(reader, 0, encoded.len() as u64, Some(&expected), &cancel)
        };
        let prepared = prepare(&mut reader)?;
        assert_eq!(
            verify_prepared_ncz_readonly(&mut reader, prepared, &expected, None, &cancel)?,
            None
        );
        let prefix = b"prefix";
        let suffix = b"suffix";
        let mut file = tempfile::tempfile()?;
        file.write_all(prefix)?;
        file.write_all(&vec![0; size as usize])?;
        file.write_all(suffix)?;
        file.seek(SeekFrom::Start(prefix.len() as u64))?;
        let mut out = BufWriter::with_capacity(4096, file);
        let prepared = prepare(&mut reader)?;
        assert_eq!(
            restore_verified_ncz_to_stage(
                &mut reader,
                prepared,
                &mut out,
                Some(&expected),
                None,
                &cancel,
                |_, _| {}
            )?,
            (size, Some(NczVerification::CounterRecovered))
        );
        assert_eq!(out.stream_position()?, prefix.len() as u64 + size);
        out.seek(SeekFrom::Start(0))?;
        let mut restored = Vec::new();
        out.get_mut().read_to_end(&mut restored)?;
        let end = prefix.len() + size as usize;
        assert_eq!(&restored[..prefix.len()], prefix);
        assert_eq!(&restored[end..], suffix);
        assert_eq!(
            Sha256::digest(&restored[prefix.len()..end]).as_slice(),
            expected.hash
        );
        Ok(())
    }

    #[test]
    #[ignore = "authorized multi-GiB NCZ and isolated QA workspace required"]
    fn stage11032_real_streamed_restore_digest_abba() -> Result<()> {
        let env_path = |name: &str| -> Result<std::path::PathBuf> {
            Ok(std::path::PathBuf::from(
                std::env::var_os(name).context("Missing QA argument")?,
            ))
        };
        let input = env_path("NSRP_STAGE4280_INPUT")?;
        let prod = env_path("NSRP_STAGE4280_KEYS")?;
        let root = env_path("NSRP_STAGE4280_OUTPUT")?;
        ensure!(!root.exists(), "Refusing previous QA workspace");
        fs::create_dir(&root)?;
        let cancel = AtomicBool::new(false);
        let mut source = crate::atomic_file::open_stable_input(&input)?;
        let stamp = crate::atomic_file::SourceStamp::capture(&source)?;
        let records = discover_expected_ncas(
            &input,
            &root.join("missing-helper"),
            &prod,
            &cancel,
            &mut |_| {},
        )?;
        let keys = KeySet::load(&prod, None)?;
        let entries = list_entries(&input, false)?;
        let (entry, expected) = entries
            .iter()
            .filter_map(|entry| {
                let lower = entry.name.to_ascii_lowercase();
                let stem = lower.strip_suffix(".ncz")?;
                Some((entry, records.get(&format!("{stem}.nca"))?))
            })
            .max_by_key(|(entry, _)| entry.size)
            .context("Missing known NCZ")?;
        ensure!(expected.size > 1024 * 1024 * 1024, "Select multi-GiB NCZ");
        let prepared = prepare_verified_ncz_region(
            &mut source,
            entry.offset,
            entry.size,
            Some(expected),
            &cancel,
        )?;
        let proof =
            verify_prepared_ncz_readonly(&mut source, prepared, expected, Some(&keys), &cancel)?
                .context("Fixture requires disk recovery")?;
        let mut reference = None;
        for streamed in [false, true, true, false] {
            let mut out = BufWriter::with_capacity(2 * 1024 * 1024, tempfile::tempfile_in(&root)?);
            let started = std::time::Instant::now();
            let prepared = prepare_verified_ncz_region(
                &mut source,
                entry.offset,
                entry.size,
                Some(expected),
                &cancel,
            )?;
            let (written, verification) = if streamed {
                restore_verified_ncz_to_stage(
                    &mut source,
                    prepared,
                    &mut out,
                    Some(expected),
                    Some(&keys),
                    &cancel,
                    |_, _| {},
                )?
            } else {
                let written = crate::formats::ncz_stream::restore_prepared_ncz_region(
                    &mut source,
                    prepared,
                    &mut out,
                    &cancel,
                    |_, _| {},
                )?;
                out.flush()?;
                let verification = verify_decoded_ncz(
                    &mut source,
                    entry.offset,
                    entry.size,
                    out.get_mut(),
                    0,
                    written,
                    expected,
                    Some(&keys),
                    &cancel,
                )?;
                (written, Some(verification))
            };
            out.flush()?;
            let elapsed = started.elapsed().as_millis();
            assert_eq!(written, expected.size);
            assert_eq!(verification, Some(proof));
            assert_eq!(out.get_ref().metadata()?.len(), expected.size);
            out.seek(SeekFrom::Start(0))?;
            let mut hash = Sha256::new();
            std::io::copy(out.get_mut(), &mut hash)?;
            let digest: [u8; 32] = hash.finalize().into();
            if let Some(reference) = reference {
                assert_eq!(digest, reference);
            } else {
                reference = Some(digest);
            }
            println!(
                "STAGE11032_RESTORE streamed={streamed} encoded_bytes={} decoded_bytes={written} verify={proof:?} elapsed_ms={elapsed} exact_output=true",
                entry.size
            );
        }
        crate::atomic_file::check_stable_input(&input, &source, &stamp)?;
        Ok(())
    }

    #[test]
    fn stage282_partial_metadata_does_not_discard_readable_digests() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let f = crate::ops::cnmt::compressed_tests::fixture(temp.path(), false)?;
        let prod = temp.path().join("synthetic.keys");
        let prod_text = f
            .keys
            .prod
            .iter()
            .map(|(name, bytes)| format!("{name} = {}", hex::encode(bytes)))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&prod, prod_text)?;
        let broken = temp.path().join("broken.ncz");
        fs::write(&broken, b"not a metadata NCZ")?;
        let container = temp.path().join("partial.nsz");
        crate::formats::pfs0::build_from_paths(
            &[
                ("a.cnmt.ncz".into(), broken),
                ("b.cnmt.ncz".into(), f.ncz_path.clone()),
            ],
            &container,
        )?;
        let mut logs = Vec::new();
        let cancel = AtomicBool::new(false);
        let expected = discover_expected_ncas(
            &container,
            &temp.path().join("missing/hactool.exe"),
            &prod,
            &cancel,
            &mut |line| logs.push(line),
        )?;
        assert_eq!(expected.len(), 3);
        assert!(logs.iter().any(|line| line.contains("1/2")));
        assert!(
            discover_expected_ncas(
                &container,
                &temp.path().join("missing/hactool.exe"),
                &prod,
                &AtomicBool::new(true),
                &mut |_| {}
            )
            .is_err()
        );
        Ok(())
    }

    fn raw_xcz_fixture(
        root: &Path,
        files: &[(String, std::path::PathBuf)],
        nested: bool,
    ) -> Result<std::path::PathBuf> {
        let secure = root.join("raw_secure.hfs0");
        if nested {
            let members = root.join("members.hfs0");
            hfs0::build_from_paths_layout(files, &members, 0x200, 1)?;
            hfs0::build_from_paths_layout(&[("data".into(), members)], &secure, 0x200, 1)?;
        } else {
            hfs0::build_from_paths_layout(files, &secure, 0x200, 1)?;
        }
        let partitions = root.join("raw_root.hfs0");
        hfs0::build_from_paths_layout(&[("secure".into(), secure)], &partitions, 0x200, 1)?;
        let mut bytes = vec![0x5a; 0x200];
        bytes[0x100..0x104].copy_from_slice(b"HEAD");
        bytes[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
        // Deliberately preserve noncanonical gamecard fields and a tail.
        // An unchanged verified copy must not normalize them.
        bytes.extend_from_slice(&fs::read(partitions)?);
        bytes.extend_from_slice(b"original trailing bytes");
        let path = root.join("raw.xcz");
        fs::write(&path, bytes)?;
        Ok(path)
    }

    #[test]
    fn raw_only_repaired_restores_discover_cnmt_and_reject_corrupt_members() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let fixture = crate::ops::cnmt::compressed_tests::fixture(temp.path(), false)?;
        let prod = temp.path().join("synthetic.keys");
        fs::write(
            &prod,
            fixture
                .keys
                .prod
                .iter()
                .map(|(name, value)| format!("{name} = {}", hex::encode(value)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let missing_tool = temp.path().join("missing-helper.exe");
        let previous = b"previous complete output";
        for (label, invalid) in [("valid", 0), ("wrong_hash", 1), ("wrong_size", 2)] {
            let case = temp.path().join(label);
            fs::create_dir(&case)?;
            let mut files = vec![(fixture.meta_name.clone(), fixture.nca_path.clone())];
            files.extend(fixture.content_paths.iter().cloned());
            if invalid != 0 {
                let mut bytes = fs::read(&files[1].1)?;
                if invalid == 1 {
                    *bytes.last_mut().unwrap() ^= 0x80;
                } else {
                    bytes.push(0x5a);
                }
                files[1].1 = case.join("changed.nca");
                fs::write(&files[1].1, bytes)?;
            }
            let nsz = case.join("raw.nsz");
            crate::formats::pfs0::build_from_paths(&files, &nsz)?;
            let xcz = raw_xcz_fixture(&case, &files, false)?;
            let nested = case.join("nested");
            fs::create_dir(&nested)?;
            let nested_xcz = raw_xcz_fixture(&nested, &files, true)?;
            for (index, (input, extension)) in [(&nsz, "nsp"), (&xcz, "xci"), (&nested_xcz, "xci")]
                .into_iter()
                .enumerate()
            {
                assert!(list_entries(input, false)?.iter().all(|entry| {
                    !crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz")
                }));
                let original = fs::read(input)?;
                let cancel = AtomicBool::new(false);
                let expected =
                    discover_expected_ncas(input, &missing_tool, &prod, &cancel, &mut |_| {})?;
                assert_eq!(expected.len(), fixture.content_paths.len());
                let output = case.join(format!("restored_{index}.{extension}"));
                fs::write(&output, previous)?;
                let restore = |cancel: &AtomicBool, progress: &mut dyn FnMut(f32)| {
                    if extension == "nsp" {
                        decompress_nsz_repaired(
                            input,
                            &output,
                            &missing_tool,
                            &prod,
                            cancel,
                            progress,
                            &mut |_| {},
                        )
                    } else {
                        decompress_xcz_repaired(
                            input,
                            &output,
                            &missing_tool,
                            &prod,
                            cancel,
                            progress,
                            &mut |_| {},
                        )
                        .map(|_| ())
                    }
                };
                let result = restore(&cancel, &mut |_| {});
                if invalid == 0 {
                    result?;
                    for (name, path) in &fixture.content_paths {
                        assert_eq!(member(&output, name)?, fs::read(path)?);
                    }
                    if extension == "xci" {
                        assert_eq!(fs::read(&output)?, original);
                    }
                    fs::write(&output, previous)?;
                    let result = restore(&cancel, &mut |done| {
                        if done > 0.0 {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    });
                    assert!(result.is_err(), "Raw copy ignored cancellation");
                } else {
                    let error = result.expect_err("Raw content bypassed discovered CNMT");
                    assert!(crate::integrity::is_mismatch(&error), "{error:#}");
                }
                assert_eq!(fs::read(&output)?, previous);
                assert_eq!(fs::read(input)?, original);
                assert!(fs::read_dir(&case)?.all(|entry| {
                    !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("nsrp_verified_")
                }));
            }
        }
        Ok(())
    }

    #[test]
    fn raw_only_discovery_preserves_unknown_and_metadata_only_members() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let fixture = crate::ops::cnmt::compressed_tests::fixture(temp.path(), false)?;
        let prod = temp.path().join("synthetic.keys");
        fs::write(
            &prod,
            fixture
                .keys
                .prod
                .iter()
                .map(|(name, value)| format!("{name} = {}", hex::encode(value)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let opaque = temp.path().join("opaque.bin");
        fs::write(&opaque, b"raw unknown content has no promised digest")?;
        let missing = temp.path().join("not-installed");
        for (label, files, keys, known) in [
            (
                "no_metadata",
                vec![("opaque.nca".into(), opaque.clone())],
                &missing,
                0,
            ),
            (
                "unreadable_metadata",
                vec![
                    ("broken.cnmt.nca".into(), opaque.clone()),
                    ("opaque.nca".into(), opaque.clone()),
                ],
                &prod,
                0,
            ),
            (
                "metadata_only",
                vec![(fixture.meta_name.clone(), fixture.nca_path.clone())],
                &prod,
                3,
            ),
        ] {
            let input = temp.path().join(format!("{label}.nsz"));
            crate::formats::pfs0::build_from_paths(&files, &input)?;
            let cancel = AtomicBool::new(false);
            let expected = discover_expected_ncas(&input, &missing, keys, &cancel, &mut |_| {})?;
            assert_eq!(expected.len(), known);
            let output = temp.path().join(format!("{label}.nsp"));
            decompress_nsz_repaired(
                &input,
                &output,
                &missing,
                keys,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            )?;
            for (name, path) in files {
                assert_eq!(member(&output, &name)?, fs::read(path)?);
            }
        }
        Ok(())
    }

    #[test]
    fn stage284_atomic_materialization_rejects_truncation_alias_and_cancel() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let f = crate::ops::cnmt::compressed_tests::fixture(temp.path(), false)?;
        let output = temp.path().join("previous.nca");
        fs::write(&output, b"previous")?;
        let entry = list_entries(&f.nsz, true)?
            .into_iter()
            .find(|e| e.name.ends_with(".ncz"))
            .context("missing NCZ")?;
        let wrong = ExpectedNca {
            size: f.nca.len() as u64 + 1,
            hash: [1; 32],
            title_id: None,
        };
        assert!(
            materialize_entry_verified(
                &f.nsz,
                &entry,
                &output,
                Some(&wrong),
                None,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        let absent = ExpectedNca {
            size: f.nca.len() as u64,
            hash: [0; 32],
            title_id: None,
        };
        assert!(
            materialize_entry_verified(
                &f.nsz,
                &entry,
                &output,
                Some(&absent),
                None,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        let mut truncated = entry.clone();
        truncated.size = 8;
        assert!(
            materialize_entry_verified(
                &f.nsz,
                &truncated,
                &output,
                None,
                None,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert!(
            materialize_entry_verified(&f.nsz, &entry, &output, None, None, &AtomicBool::new(true))
                .is_err()
        );
        assert!(
            materialize_entry_verified(&f.nsz, &entry, &f.nsz, None, None, &AtomicBool::new(false))
                .is_err()
        );
        assert_eq!(fs::read(&output)?, b"previous");
        let record = ExpectedNca {
            size: f.nca.len() as u64,
            hash: Sha256::digest(&f.nca).into(),
            title_id: None,
        };
        assert_eq!(
            materialize_entry_verified(
                &f.nsz,
                &entry,
                &output,
                Some(&record),
                None,
                &AtomicBool::new(false)
            )?,
            Some(NczVerification::Exact)
        );
        assert_eq!(fs::read(output)?, f.nca);
        Ok(())
    }

    #[test]
    fn stage6030_materialization_buffers_are_bounded_by_member() {
        for (size, capacity) in [
            (0, 1),
            (1, 1),
            (65536, 65536),
            (2 * 1024 * 1024, 2 * 1024 * 1024),
            (u64::MAX, 2 * 1024 * 1024),
        ] {
            assert_eq!(materialization_buffer_size(size), capacity);
        }
    }

    #[test]
    fn stage6030_raw_member_cancel_after_read_does_not_write_payload() -> Result<()> {
        struct CancellingReader<'a> {
            cursor: std::io::Cursor<Vec<u8>>,
            cancel: &'a AtomicBool,
        }
        impl Read for CancellingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.cursor.read(buf)?;
                if n != 0 {
                    self.cancel.store(true, Ordering::Relaxed);
                }
                Ok(n)
            }
        }
        impl Seek for CancellingReader<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(pos)
            }
        }
        let cancel = AtomicBool::new(false);
        let mut reader = CancellingReader {
            cursor: std::io::Cursor::new(vec![0x42; 4096]),
            cancel: &cancel,
        };
        let mut stage = BufWriter::new(tempfile::tempfile()?);
        stage.write_all(b"prior")?;
        assert!(
            copy_raw_member_verified(
                &mut reader,
                0,
                4096,
                &mut stage,
                None,
                None,
                &mut [0u8; 4096],
                &cancel,
            )
            .is_err()
        );
        stage.flush()?;
        assert_eq!(stage.get_ref().metadata()?.len(), 5);
        Ok(())
    }

    #[test]
    fn stage2740_raw_materialization_validates_cnmt_before_publish() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("package.nsp");
        let output = temp.path().join("member.nca");
        let bytes = b"raw entry with independent digest";
        let mut data = b"prefix".to_vec();
        data.extend(bytes);
        data.extend(b"suffix");
        fs::write(&source, &data)?;
        fs::write(&output, b"previous")?;
        let entry = ContainerEntry {
            name: "test.nca".into(),
            offset: 6,
            size: bytes.len() as u64,
        };
        let record = ExpectedNca {
            size: entry.size,
            hash: Sha256::digest(bytes).into(),
            title_id: None,
        };
        let mut wrong = record.clone();
        wrong.hash[0] ^= 1;
        let cancel = AtomicBool::new(false);
        assert!(
            materialize_entry_verified(&source, &entry, &output, Some(&wrong), None, &cancel)
                .is_err()
        );
        wrong = record.clone();
        wrong.hash = [0; 32];
        assert!(
            materialize_entry_verified(&source, &entry, &output, Some(&wrong), None, &cancel)
                .is_err()
        );
        wrong = record.clone();
        wrong.size += 1;
        assert!(
            materialize_entry_verified(&source, &entry, &output, Some(&wrong), None, &cancel)
                .is_err()
        );
        assert!(materialize_entry_verified(&source, &entry, &source, None, None, &cancel).is_err());
        assert_eq!(fs::read(&output)?, b"previous");
        assert_eq!(
            materialize_entry_verified(&source, &entry, &output, Some(&record), None, &cancel)?,
            Some(NczVerification::Exact)
        );
        assert_eq!(fs::read(&output)?, bytes);
        assert_eq!(fs::read(&source)?, data);
        Ok(())
    }

    #[test]
    fn stage262_cnmt_expected_map_rejects_conflicting_records() -> Result<()> {
        let mut one = CnmtInfo {
            cnmt_nca_name: "synthetic.cnmt.nca".into(),
            title_id: "0100123456780000".into(),
            version: 1,
            meta_type: ContentMetaType::Base,
            required_system_version: 0,
            contents: vec![CnmtContent {
                hash: [42; 32],
                nca_id: "aabbccddeeff00112233445566778899".into(),
                size: 1024,
                content_type: 1,
            }],
            raw: vec![],
        };
        let name = format!("{}.nca", one.contents[0].nca_id);
        let mut two = one.clone();
        two.title_id = "0100123456780800".into();
        assert_eq!(
            expected_ncas(&[one.clone(), two.clone()])?[&name].title_id,
            None
        );
        two.contents[0].size += 1;
        assert!(expected_ncas(&[one.clone(), two.clone()]).is_err());
        two.contents[0].size -= 1;
        two.contents[0].hash[0] ^= 1;
        assert!(expected_ncas(&[one.clone(), two]).is_err());
        one.contents[0].hash = [0; 32];
        assert!(expected_ncas(&[one])?.is_empty());
        Ok(())
    }

    fn member(path: &Path, name: &str) -> Result<Vec<u8>> {
        let entries = list_entries(path, false)?;
        let e = entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .context("missing member")?;
        let mut f = File::open(path)?;
        f.seek(SeekFrom::Start(e.offset))?;
        let mut bytes = vec![0; usize::try_from(e.size)?];
        f.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    #[ignore = "requires independent Stage263 synthetic package references"]
    fn stage265_verified_ncz_package_paths_and_combined_reference() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage263_ncz_packages");
        let correct = fs::read(
            root.parent()
                .unwrap()
                .join("stage254_ctr_reference/standard.nca"),
        )?;
        let prod = root.join("synthetic.keys");
        let missing_tool = root.join("not-installed.exe");
        let work = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
        let previous = b"previous user output";
        for row in manifest.as_array().context("manifest array")? {
            let case = row["case"].as_str().context("case")?;
            let name = row["name"].as_str().context("name")?;
            let valid = matches!(case, "standard" | "legacy" | "combined");
            let nsz = root.join(format!("{case}.nsz"));
            let original = fs::read(&nsz)?;
            let case_work = work.path().join(case);
            fs::create_dir(&case_work)?;
            let expected =
                discover_expected_ncas(&nsz, &missing_tool, &prod, &cancel, &mut |_| {})?;
            assert_eq!(expected.len(), 1, "{case}: metadata discovery");
            assert_eq!(
                hex::encode(expected[name].hash),
                row["expected"].as_str().unwrap()
            );
            let nsp = case_work.join("output.nsp");
            fs::write(&nsp, previous)?;
            let result = decompress_nsz_repaired(
                &nsz,
                &nsp,
                &missing_tool,
                &prod,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            );
            if valid {
                result.with_context(|| format!("NSP {case}"))?;
                assert_eq!(member(&nsp, name)?, correct);
                assert!(Pfs0Index::parse(&nsp)?.entry("test.cnmt.nca").is_some());
            } else {
                assert!(result.is_err(), "{case} NSP published");
                assert_eq!(fs::read(&nsp)?, previous);
            }
            let encoded_name = format!("{}.ncz", name.trim_end_matches(".nca"));
            let secure = case_work.join("secure.hfs0");
            hfs0::build_from_paths_layout(
                &[
                    (
                        "test.cnmt.nca".into(),
                        root.join(format!("{case}.meta.nca")),
                    ),
                    (encoded_name, root.join(format!("{case}.ncz"))),
                ],
                &secure,
                0x200,
                1,
            )?;
            let root_hfs = case_work.join("root.hfs0");
            hfs0::build_from_paths_layout(&[("secure".into(), secure)], &root_hfs, 0x200, 1)?;
            let xcz = case_work.join("source.xcz");
            let mut header = vec![0; 0x200];
            header[0x100..0x104].copy_from_slice(b"HEAD");
            header[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
            let root_bytes = fs::read(root_hfs)?;
            header[0x138..0x140].copy_from_slice(&(root_bytes.len() as u64).to_le_bytes());
            header[0x140..0x160].copy_from_slice(&Sha256::digest(&root_bytes));
            header.extend_from_slice(&root_bytes);
            fs::write(&xcz, &header)?;
            let xci = case_work.join("output.xci");
            fs::write(&xci, previous)?;
            let result = decompress_xcz_repaired(
                &xcz,
                &xci,
                &missing_tool,
                &prod,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            );
            if valid {
                result.with_context(|| format!("XCZ {case}"))?;
                assert_eq!(member(&xci, name)?, correct);
            } else {
                assert!(result.is_err(), "{case} XCZ published");
                assert_eq!(fs::read(&xci)?, previous);
            }
            let converted = case_work.join("converted.nsp");
            fs::write(&converted, previous)?;
            let result = crate::ops::convert::container_to_nsp(
                &xcz,
                &converted,
                &missing_tool,
                &prod,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            );
            if valid {
                result.with_context(|| format!("XCZ->NSP {case}"))?;
                assert_eq!(member(&converted, name)?, correct);
            } else {
                assert!(result.is_err(), "{case} XCZ->NSP published");
                assert_eq!(fs::read(&converted)?, previous);
            }
            for input in [&nsz, &xcz] {
                let out = case_work.join(format!(
                    "extract_{}",
                    input.extension().unwrap().to_string_lossy()
                ));
                fs::create_dir(&out)?;
                fs::write(out.join(name), previous)?;
                let result = extract(
                    input,
                    &out,
                    &case_work,
                    &missing_tool,
                    &prod,
                    &ExtractOptions {
                        selected_names: vec![name.to_owned()],
                        unpack_nca: false,
                    },
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                );
                if valid {
                    result.with_context(|| format!("Extract {case}"))?;
                    assert_eq!(fs::read(out.join(name))?, correct);
                } else {
                    assert!(result.is_err(), "{case} extraction published");
                    assert_eq!(fs::read(out.join(name))?, previous);
                }
            }
            assert_eq!(fs::read(&nsz)?, original);
            assert_eq!(fs::read(&xcz)?, header);
            println!(
                "STAGE265_CASE {case} valid={valid} nsp=true xci=true direct_nsp=true extract_nsz=true extract_xcz=true"
            );
        }
        let standalone = work.path().join("unverified.nsz");
        crate::formats::pfs0::build_from_paths(
            &[("opaque.ncz".into(), root.join("legacy.ncz"))],
            &standalone,
        )?;
        let restored = work.path().join("unverified.nsp");
        decompress_nsz(&standalone, &restored, &cancel, &mut |_| {}, &mut |_| {})?;
        let bytes = member(&restored, "opaque.nca")?;
        assert_ne!(bytes, correct);
        let standard = crate::formats::ncz::decompress_to_nca(&fs::read(root.join("legacy.ncz"))?)?;
        assert_eq!(bytes, standard);
        assert!(
            decompress_nsz(&standalone, &standalone, &cancel, &mut |_| {}, &mut |_| {}).is_err()
        );
        Ok(())
    }
}
