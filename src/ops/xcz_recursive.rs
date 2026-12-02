//! Bounded restore of compressed leaves beyond the ordinary gamecard
//! partition depth. Rebuild only ancestors of transformed NCZs; copy all
//! other subtrees, including their padding and opaque members, verbatim.

use super::super::RestoreInventory;
use super::{COPY_BUFFER, RawMemberCheck, XczStats, copy_region, replace_extension, sha256_range};
use crate::{
    atomic_file::SourceStamp,
    formats::{
        hfs0::{self, Hfs0Index},
        ncz_stream::restore_prepared_ncz_region,
    },
    keys::KeySet,
    ops::ncz_integrity::{
        ExpectedNcas, NczVerification, copy_raw_member_verified_with_progress,
        planned_decoded_size, prepare_verified_ncz_region, verify_decoded_ncz,
    },
};
use anyhow::{Context, Result, ensure};
use byteorder::{LittleEndian, WriteBytesExt};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

struct Member {
    name: String,
    offset: u64,
    source_size: u64,
    output_size: u64,
    action: Action,
}

enum Action {
    Copy,
    Decode,
    Rebuild(Box<Partition>),
}

struct Partition {
    members: Vec<Member>,
    output_size: u64,
    source_payload: u64,
    decoded: usize,
}

#[derive(Default)]
struct PlanBudget {
    seen: HashSet<u64>,
    entries: usize,
    name_bytes: usize,
}

fn is_leaf(name: &str) -> bool {
    [".nca", ".ncz", ".tik", ".cert"]
        .iter()
        .any(|suffix| crate::formats::name::ends_with_ascii_case(name, suffix))
}

fn plan_partition<R: Read + Seek>(
    source: &mut R,
    root: &Hfs0Index,
    file_size: u64,
    depth: usize,
    expected: Option<&ExpectedNcas>,
    cancel: &AtomicBool,
    budget: &mut PlanBudget,
) -> Result<Partition> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    ensure!(
        depth <= 8 && budget.seen.len() < 16_384 && budget.seen.insert(root.base),
        "Recursive HFS0 depth or partition limit"
    );
    budget.entries = budget
        .entries
        .checked_add(root.entries.len())
        .context("HFS0 entry count overflow")?;
    ensure!(budget.entries <= 200_000, "Recursive HFS0 member limit");
    let mut members = Vec::new();
    members
        .try_reserve_exact(root.entries.len())
        .context("Recursive HFS0 allocation failed")?;
    let mut source_payload = 0u64;
    let mut decoded = 0usize;
    for entry in &root.entries {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        budget.name_bytes = budget
            .name_bytes
            .checked_add(entry.name.len())
            .context("HFS0 name budget overflow")?;
        ensure!(
            budget.name_bytes <= 64 * 1024 * 1024,
            "Recursive HFS0 name budget exceeded"
        );
        let offset = root
            .data_start
            .checked_add(entry.offset)
            .context("HFS0 offset overflow")?;
        ensure!(
            offset
                .checked_add(entry.size)
                .is_some_and(|end| end <= file_size),
            "HFS0 source extent exceeds file"
        );
        source_payload = source_payload
            .checked_add(entry.size)
            .context("HFS0 payload size overflow")?;
        let (name, output_size, action) =
            if crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz") {
                let name = replace_extension(&entry.name, "nca");
                let record = expected.and_then(|map| map.get(&name.to_ascii_lowercase()));
                let size = planned_decoded_size(source, offset, entry.size, true, record, cancel)?;
                decoded += 1;
                (name, size, Action::Decode)
            } else if !is_leaf(&entry.name)
                && let Some(sub) =
                    Hfs0Index::read_partition_index(source, offset, entry.size, file_size)?
            {
                let plan =
                    plan_partition(source, &sub, file_size, depth + 1, expected, cancel, budget)?;
                if plan.decoded == 0 {
                    (entry.name.clone(), entry.size, Action::Copy)
                } else {
                    ensure!(
                        plan.source_payload <= entry.size,
                        "Nested HFS0 payload exceeds partition"
                    );
                    decoded += plan.decoded;
                    (
                        entry.name.clone(),
                        plan.output_size,
                        Action::Rebuild(Box::new(plan)),
                    )
                }
            } else {
                (entry.name.clone(), entry.size, Action::Copy)
            };
        members.push(Member {
            name,
            offset,
            source_size: entry.size,
            output_size,
            action,
        });
    }
    let output_size = if decoded != 0 {
        let names = members.iter().map(|m| m.name.clone()).collect::<Vec<_>>();
        let sizes = members.iter().map(|m| m.output_size).collect::<Vec<_>>();
        hfs0::planned_stream_length(&names, &sizes, 0x200, 1)?
    } else {
        0
    };
    Ok(Partition {
        members,
        output_size,
        source_payload,
        decoded,
    })
}

/// Preflight all known raw leaves, including leaves inside a subtree which
/// will be copied as an opaque extent. The sorted extents let the writer
/// hash them during that single copy, without an extra payload pass.
fn raw_checks<'a, R: Read + Seek>(
    source: &mut R,
    file_size: u64,
    inventory: &'a RestoreInventory,
    expected: Option<&'a ExpectedNcas>,
    cancel: &AtomicBool,
) -> Result<Vec<RawMemberCheck<'a>>> {
    let mut checks = Vec::new();
    let Some(expected) = expected else {
        return Ok(checks);
    };
    for entry in &inventory.leaves {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        if crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz") {
            continue;
        }
        let Some(record) = expected.get(&entry.name.to_ascii_lowercase()) else {
            continue;
        };
        planned_decoded_size(
            source,
            entry.offset,
            entry.size,
            false,
            Some(record),
            cancel,
        )?;
        if entry.size == 0 {
            crate::ops::ncz_integrity::verify_raw_member_region(
                source,
                entry.offset,
                0,
                record,
                None,
                &mut [0; 1],
                cancel,
            )?;
        } else {
            checks.push(RawMemberCheck {
                offset: entry.offset,
                size: entry.size,
                name: &entry.name,
                record,
            });
        }
    }
    checks.sort_unstable_by_key(|check| check.offset);
    let mut previous = 0u64;
    for check in &checks {
        let end = check
            .offset
            .checked_add(check.size)
            .context("Raw verification extent overflow")?;
        ensure!(
            check.offset >= previous && end <= file_size,
            "Overlapping recursive raw verification extents"
        );
        previous = end;
    }
    Ok(checks)
}

struct Writer<'a> {
    source: &'a mut BufReader<File>,
    scratch: Vec<u8>,
    checks: Vec<RawMemberCheck<'a>>,
    expected: Option<&'a ExpectedNcas>,
    keys: Option<&'a KeySet>,
    cancel: &'a AtomicBool,
    progress: &'a mut dyn FnMut(f32),
    log: &'a mut dyn FnMut(String),
    total: u64,
    done: u64,
    decoded: usize,
    checked: usize,
}

fn report(progress: &mut dyn FnMut(f32), done: u64, total: u64) {
    progress(((done as f64 / total.max(1) as f64).clamp(0.0, 1.0) * 0.95) as f32);
}

impl Writer<'_> {
    fn copy_extent(&mut self, member: &Member, out: &mut File) -> Result<()> {
        let start = member.offset;
        let end = start
            .checked_add(member.source_size)
            .context("Copy extent overflow")?;
        let first = self.checks.partition_point(|check| check.offset < start);
        let last = self.checks.partition_point(|check| check.offset < end);
        let mut copied = start;
        let mut direct = BufWriter::with_capacity(0, out);
        let base = self.done;
        let total = self.total;
        let progress = &mut *self.progress;
        for check in &self.checks[first..last] {
            ensure!(
                check.offset >= copied && check.offset + check.size <= end,
                "Raw verification crosses recursive member extent"
            );
            copy_raw_member_verified_with_progress(
                self.source,
                copied,
                check.offset - copied,
                &mut direct,
                None,
                None,
                &mut self.scratch,
                self.cancel,
                &mut |n, _| report(progress, base + (copied - start) + n, total),
            )?;
            let result = copy_raw_member_verified_with_progress(
                self.source,
                check.offset,
                check.size,
                &mut direct,
                Some(check.record),
                self.keys,
                &mut self.scratch,
                self.cancel,
                &mut |n, _| report(progress, base + (check.offset - start) + n, total),
            )?;
            if let Some(result) = result
                && result != NczVerification::Exact
            {
                (self.log)(format!(
                    "Verified historical nested NCA: {} ({result:?})",
                    check.name
                ));
            }
            copied = check.offset + check.size;
            self.checked += 1;
        }
        copy_raw_member_verified_with_progress(
            self.source,
            copied,
            end - copied,
            &mut direct,
            None,
            None,
            &mut self.scratch,
            self.cancel,
            &mut |n, _| report(progress, base + (copied - start) + n, total),
        )?;
        direct.flush()?;
        Ok(())
    }

    fn write_member(&mut self, member: &Member, out: &mut File) -> Result<()> {
        ensure!(!self.cancel.load(Ordering::Relaxed), "operation cancelled");
        let start = out.stream_position()?;
        let before = self.done;
        match &member.action {
            Action::Copy => self.copy_extent(member, out)?,
            Action::Decode => {
                let record = self
                    .expected
                    .and_then(|map| map.get(&member.name.to_ascii_lowercase()));
                let prepared = prepare_verified_ncz_region(
                    self.source,
                    member.offset,
                    member.source_size,
                    record,
                    self.cancel,
                )?;
                ensure!(
                    prepared.size() == member.output_size,
                    "Nested NCZ size changed after preflight"
                );
                let capacity = if prepared.prefer_direct_materialization() {
                    0
                } else {
                    member.output_size.clamp(1, COPY_BUFFER as u64) as usize
                };
                let written = {
                    let mut buffered = BufWriter::with_capacity(capacity, &mut *out);
                    let total = self.total;
                    let progress = &mut *self.progress;
                    let written = restore_prepared_ncz_region(
                        self.source,
                        prepared,
                        &mut buffered,
                        self.cancel,
                        |n, length| {
                            let fraction = if length == 0 {
                                1.0
                            } else {
                                (n as f64 / length as f64).min(1.0)
                            };
                            report(
                                progress,
                                before + (member.source_size as f64 * fraction) as u64,
                                total,
                            );
                        },
                    )?;
                    buffered.flush()?;
                    written
                };
                ensure!(
                    written == member.output_size,
                    "Nested NCZ decoded length mismatch"
                );
                if let Some(record) = record {
                    let result = verify_decoded_ncz(
                        self.source,
                        member.offset,
                        member.source_size,
                        out,
                        start,
                        written,
                        record,
                        self.keys,
                        self.cancel,
                    )?;
                    if result != NczVerification::Exact {
                        (self.log)(format!(
                            "Verified historical nested NCZ: {} ({result:?})",
                            member.name
                        ));
                    }
                }
                self.decoded += 1;
                (self.log)(format!("NCZ restored: {}", member.name));
            }
            Action::Rebuild(plan) => self.write_partition(plan, out)?,
        }
        ensure!(
            out.stream_position()?.checked_sub(start) == Some(member.output_size),
            "Recursive HFS0 output extent mismatch"
        );
        let done = before
            .checked_add(member.source_size)
            .context("Restore progress overflow")?;
        ensure!(
            self.done <= done,
            "Nested restore progress exceeds source extent"
        );
        self.done = done;
        report(self.progress, self.done, self.total);
        Ok(())
    }

    fn write_partition(&mut self, plan: &Partition, out: &mut File) -> Result<()> {
        let names = plan
            .members
            .iter()
            .map(|m| m.name.clone())
            .collect::<Vec<_>>();
        let actual = hfs0::build_to_stream(&names, out, 0x200, 1, self.cancel, |index, out| {
            self.write_member(&plan.members[index], out)
        })?;
        ensure!(
            actual == plan.output_size,
            "Recursive HFS0 partition size differs from preflight"
        );
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::ops::xcz) fn restore_recursive(
    input: &Path,
    output: &Path,
    source: &mut BufReader<File>,
    stamp: &SourceStamp,
    root: &Hfs0Index,
    header_base: Option<u64>,
    inventory: &RestoreInventory,
    verification: Option<(&ExpectedNcas, Option<&KeySet>)>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    let expected = verification.map(|(map, _)| map);
    let keys = verification.and_then(|(_, keys)| keys);
    let plan = plan_partition(
        source,
        root,
        stamp.length,
        0,
        expected,
        cancel,
        &mut PlanBudget::default(),
    )?;
    let count = inventory
        .leaves
        .iter()
        .filter(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz"))
        .count();
    ensure!(
        plan.decoded > 0 && plan.decoded == count,
        "Recursive plan omitted an NCZ leaf"
    );
    let checks = raw_checks(source, stamp.length, inventory, expected, cancel)?;
    let length = root
        .base
        .checked_add(plan.output_size)
        .context("Recursive XCI total length overflow")?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::atomic_file::ensure_distinct_output([input], output)?;
    crate::atomic_file::check_stable_input(input, source.get_ref(), stamp)?;
    fs::create_dir_all(parent)?;
    crate::disk_space::ensure_disk_space(parent, length)?;
    let mut stage = tempfile::Builder::new()
        .prefix("nsrp_xcz_recursive_")
        .tempfile_in(parent)?;
    let mut writer = Writer {
        source,
        scratch: crate::memory_budget::try_zeroed::<u8>(COPY_BUFFER)?,
        checks,
        expected,
        keys,
        cancel,
        progress,
        log,
        total: plan.source_payload,
        done: 0,
        decoded: 0,
        checked: 0,
    };
    let out = stage.as_file_mut();
    copy_region(
        writer.source,
        0,
        root.base,
        out,
        &mut writer.scratch,
        cancel,
    )?;
    writer.write_partition(&plan, out)?;
    ensure!(
        writer.decoded == count
            && writer.checked == writer.checks.len()
            && writer.done == plan.source_payload,
        "Recursive restoration omitted a planned member"
    );
    ensure!(
        out.metadata()?.len() == length,
        "Recursive XCI final size differs from plan"
    );
    if let Some(base) = header_base {
        let hash = sha256_range(
            out,
            root.base,
            plan.output_size,
            &mut writer.scratch,
            cancel,
        )?;
        out.seek(SeekFrom::Start(base + 0x138))?;
        out.write_u64::<LittleEndian>(plan.output_size)?;
        out.seek(SeekFrom::Start(base + 0x118))?;
        out.write_u32::<LittleEndian>((length / 0x200).min(u32::MAX as u64) as u32)?;
        out.seek(SeekFrom::Start(base + 0x140))?;
        out.write_all(&hash)?;
    }
    out.sync_all()?;
    ensure!(
        out.metadata()?.len() == length,
        "Recursive XCI final length mismatch"
    );
    crate::atomic_file::check_stable_input(input, writer.source.get_ref(), stamp)?;
    crate::atomic_file::ensure_distinct_output([input], output)?;
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    stage
        .persist(output)
        .context("Recursive XCI publication failed")?;
    (writer.progress)(1.0);
    Ok(XczStats {
        nca_count: 0,
        ncz_count: count,
        input_size: stamp.length,
        output_size: length,
    })
}
