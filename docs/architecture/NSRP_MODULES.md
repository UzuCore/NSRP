# NSRP source modules

NSRP keeps its public Git root at the Rust source root. Local development
history/QA in the parent workspace is **not** part of the GitHub source.

## Main program

`src/main.rs` wires the egui/eframe GUI and job pipeline. It delegates to:

- `src/egui_runtime.rs`, `src/egui_runtime/`: view rendering, UI contracts,
  font selection, DPI handling and Windows integration.
- `src/drop_support.rs`, `src/drop_runtime.rs`: file/folder drop routing
  and tab-epoch validation, with OLE integration in `egui_runtime/win.rs`.
- `src/recovery_ui.rs`: recovery journal rendering and guarded actions.
- `src/updater.rs`: trusted release metadata, commit comparison, bounded ZIP
  extraction, SHA-256 manifest verification and staged installer handshake.
- `src/update_ui.rs`: Help menu's update UX and background update work.

## Processing library

`src/lib.rs` exposes the independent Rust processing modules.

- `src/formats/` includes strict NCA, NCZ, PFS0, HFS0 and BKTR parsing.
- `src/ops/` contains patch, conversion, compression, native XCI,
  source-safe copy/recovery and streaming modules.
- `src/ops/native_nca_builder.rs`: native Program/Control NCA rebuild,
  IVFC hash regeneration, ExeFS PFS0 reconstruction and verified BKTR
  flattening. Unhandled layouts are rejected without publishing output;
  the older GPL NCA builder is not included.
- `src/crypto.rs`, `keys.rs`: in-memory key/crypto operations; *real key files
  are runtime inputs and never tracked in Git*.
- `src/disk_space.rs`: early output free-space checks.
- `src/workspace.rs`: embedded resources and per-user local workspaces;
  data discovery prefers the actual private key location over source assets.
  Changed runtime resources are written to a synced same-directory temporary
  file before atomic publication; an interrupted write cannot truncate a
  previously installed resource.

## Current native routing and compatibility boundary

| Operation | Native path | Unsupported-input behavior |
| --- | --- | --- |
| CNMT inspection | Bounded NCA/NCZ region reader, declared PartitionFS data-layer bounds and authenticated native metadata storage | Reject unverified storage; no external decoder fallback |
| Ordinary Program extraction | Selective RomFS/ExeFS reader in `native_fs.rs`, authenticated native storage readers and bounded decompression | Preserve raw NCA or prior output when required storage cannot be verified |
| BKTR Program extraction | Verified overlays and supported compressed storage; bounded physical mappings; self-contained updates or a validated base | Reject missing inherited data and unverified layouts |
| Control metadata and RomFS | Native NCA region reader | Reject unsupported sections |
| CNMT payload edits | Standard SHA256 PartitionFS in native_cnmt_edit.rs; select unique CNMT across standard sections, verify selected hierarchy and exact payload, preserve other sections byte-identically | No external edit fallback; unqualified layouts fail without publishing a modified archive |
| Default XCI packaging | Native direct or virtual streaming with bounded HFS0 indexes, verified preset inputs and readback checks | Reject unqualified presets; `legacy-xci-builder` only enables historical Windows INI syntax for the native writer |

All current profiles embed and launch zero external ROM processing tools.
The historical NCA feature names are inert compatibility aliases. Ignored
local reference tests may use an independently verified oracle, but it is
not a runtime dependency or a release input. Requested Program trees must
contain verified regular files before publication; partial failures are not
successful extraction. This is not a claim of universal native NCA support.

## Batch outputs and verified restoration

Conversion and merge plan their final destination against every original
source before staging or publication. GUI conversion/compression/restore
batches also reject duplicate output destinations before processing begins,
including when a destination would replace a different input in the batch.
File identity checks include hard links. This preflight does not reserve a
destination against unrelated concurrent processes.

When CNMT expectations are available, NSZ and both XCZ writers validate raw
members as well as reconstructed NCZ members. A failed size or digest check
does not replace a prior output. Historical header verification remains a
full-body digest comparison; it does not silently accept altered payloads.
Members without an independently known expectation retain their existing
copy behavior.

The decompression tab's manual worker preference is scoped to its operation
thread. Auto retains the existing scheduling policy, and both choices remain
subject to the decoder's memory budget. Failed update preparation owns and
removes its partial download directory; verified updates and recovery data
from other attempts are retained.

## Historical validation notes

The stage notes below describe behavior and evidence at earlier revisions.
References to removed helper fallbacks or earlier feature defaults are
historical; the current routing above and native-only checkpoint below
describe the active source.

The PFS0 index validates the full table size against its bounded container
before allocating entry and string tables. Sparse QA files exercise 64-bit
offsets without writing a full multi-GiB archive. These tests complement,
rather than replace, actual package and emulator compatibility checks.

Stage 201-220: path-based HFS0 assembly now shares the bounded streaming
writer and atomically publishes only a verified staged index. PFS0 and
HFS0 path-based writers reject input/output aliases, including hard links.
XCI publication consumes each matching physical NCA record only once.
Independent synthetic HFS0/PFS0 outputs match the reference bytes and
external extraction results. Legacy hacbuild selected F8 for synthetic
images just below, exactly at, and 512 bytes above 2 GiB. This observation
does not establish arbitrary capacity-boundary compatibility; retain the
existing conservative native capacity policy and compatibility profiles.

Stage 221-240: independent synthetic hacbuild references cover sector-edge
payload lengths, mixed ASCII case order, and additional opaque auxiliary
entries. Capacity probes at the 2/4 GiB payload boundaries confirm that
the full output length alone does not establish the legacy tier transition.
Keep an 8 MiB conservative exclusion on both sides of unverified transitions.
The shared container extractor checks all extents, normalized destination
names and source aliases before writes; each raw file is staged on the
destination volume and published after size validation and sync. Unpacked
directory publication preserves the raw file until the new tree is ready,
rolls back on publication failure, and retains a recovery copy if rollback
is blocked. RomFS scanning shares the container path validator, checks
cancellation while walking metadata, bounds retained path memory and refuses
to truncate an existing file. Compressed worker indexes retain their actual
validated physical size. A pinned hactool fatal header diagnostic is treated
as failure even with exit status zero. Independent plaintext RomFS and
synthetic multi-leaf compression references are not real-game or arbitrary
encrypted storage compatibility evidence; retain the legacy profiles.

Stage 241-260: independent hacbuild references observe distinct codes for
an 8 GiB + 512-byte total image and a raw 8 GiB payload. The conservative
capacity gate remains; 16/32 GiB boundary probes require more free space.
Public preset extrema and formatting are compared byte-for-byte beyond the
unsigned signature. NCA3 sections must not overlap each other or the
header, and declared extents must stay inside the bounded input. Recognized
plain/CTR/XTS two-layer PartitionFS now shares complete streaming SHA256
verification, with bounded batches instead of per-block I/O. Descriptor-less
legacy reads are not authenticated; unsupported layouts retain fallback.
BKTR worker indexes bind to the validated source file identity, length,
modification timestamp and key; declared crypto leaf boundaries are checked.
Sparse/unknown metadata storage is rejected rather than interpreted as a
plain overlay. A synthetic multi-leaf indirect/CTR-EX/compressed overlay
revealed an erroneous prefix nibble in the CTR block counter. Independent
LibHac verified the standard 64-bit prefix / 64-bit block-index convention.
The common CTR and BKTR cursor now use that standard. Historical NSRP NCZ
output with the old convention cannot be identified from its table alone:
only the staged XCI merge and NSZ-to-XCI paths may recover it when an
independently supplied full SHA256 matches the alternate reconstruction.
Other old-archive recovery paths and combined rights-header/counter cases
require additional validation before promoting the default build. Existing
installed executables and the default compatibility feature selection
remain untouched. These synthetic checks do not establish retail NCA,
arbitrary sparse storage or emulator compatibility.

Stage 96-120 hardening: PFS0 readers reject overlapping nonempty payloads;
writers bound their name tables, honor early cancellation, and sync staged
files before publication. Program and title patch assembly stream unchanged
regions from private normalized snapshots instead of creating a second NCA
tree. XCZ intermediates use unique task-owned directories. CNMT inspection
reads the documented 32-bit system-version field only for application/patch
metadata; the adjacent application-version or extended-data-length field
must remain intact. Legacy metadata helpers now require a successful exit,
bounded source-sized output, and an exact match to the selected payload.
Complete native metadata reconstruction remains unverified and is not
claimed by this change. Recovery logs and compressed NACP title tables
have hard read/decompression bounds; an incomplete final recovery record
is preserved for manual inspection rather than interpreted as completion.

NSL maintains a separate vendored `nsrp-core`. Its integration API, patches
and build requirements must be reviewed and tested before selectively porting
new NSRP changes; replacing that fork wholesale is not a supported update.

## Distribution boundary

`build.rs` embeds the full 40-character Git commit and package version into
the binary, compiles Slint and adds the Windows icon. `scripts/embedded_files.sha256`
verifies exact helper binaries before building.

`scripts/package.ps1` creates a clean allowlisted ZIP; `verify-package.ps1`
independently hashes every ZIP entry; `test-auto-update.ps1` exercises the
real installer on a disposable directory and checks rollback and data safety.

`scripts/check-third-party-attribution.ps1` enforces Slint Royalty-free 2.0
desktop attribution (`AboutSlint` in Help > About) and source/ZIP license
notices. The exact pinned upstream Slint license is included alongside other
external-tool licenses. This is distinct from proving exact binary build
provenance for older hactool/hactoolnet/hacbuild tools.

`scripts/publish_release.ps1` is a separate **local workstation** publisher
that copies a built source release to the parent NSRP workspace root and dist.
The GitHub Actions source `build.bat` does not invoke that local publisher.


## Verified NCZ reconstruction (Stage 261-280)

`ops/ncz_integrity.rs` centralizes expected CNMT content size/digest
validation for private output stages. Standard reconstruction is checked
first; historical counter reconstruction and read-only virtual header
comparison are selected only by a matching full SHA-256. This is content
integrity, not proof of a retail signature. Missing expected digests retain
standard decoding without selecting an alternate counter. Conflicting
non-placeholder content records are rejected.

NSZ/XCZ reconstruction, direct container-to-NSP, extraction, merge and
patch-input normalization share this validation where metadata is available.
Publication of repaired archives is staged on the destination volume.
BKTR declared root offsets must match validated leaf starts; shared readers
preserve source identity stamps and recheck sources after extraction.
Sparse/unknown extensions remain unsupported. XCI numeric and hex formatting
equivalence is accepted only for the previously verified preset values.
The default compatibility profile remains unchanged.


## Stage 281-300: split integrity and boundary qualification

Single-entry materialization is now shared by split, merge, patch-input
and title support. Reconstructed NCZ bytes are staged on the destination
volume; known CNMT size and digest are checked before publication. Unknown
digests retain standard decoding only. Metadata discovery keeps readable
records even if another entry is unavailable. Split resolves canonical
.cnmt.nca names against actual .cnmt.ncz records, refuses ambiguous
matches, and propagates cancellation to final PFS0 construction. Metadata
PartitionFS integrity reads are cancellable during hash and payload reads.

The native XCI capacity guard is unchanged: manual hacbuild construction
from a sparse synthetic root verified a 32 GiB + 512 byte output with card
code E2, not evidence that all boundary layouts are safe for native
promotion. Five mixed partition references were checked; the 23-entry
secure index retains native full-index hash coverage rather than the
external builder's first-sector-only coverage. Windows reserved filenames
remain rejected. Independently mutated synthetic NCA descriptors verify
rejection of unsupported indirect, sparse, compression and metadata
layouts before extraction. No real-game or retail-signature qualification
is claimed.


## Stage 301-320: direct split and verified RomFS scope

Split retains a stable read-only input handle. On Windows that handle denies
concurrent write/delete sharing; identity, size and modification time are
checked at discovery, per-package and publication boundaries. This is not a
cryptographic snapshot. Unchanged members stream directly into the private
NSP stage, checking known CNMT size/digest during copying; the historical
header match remains read-only. NCZ scratch belongs to each output package
and is removed before processing the next. A sized PFS0 stream preflights
disk capacity and checks each written length. Primary metadata failures
abort split, while unresolved secondary metadata is logged instead of
silently discarded. Unknown expected digests are explicitly unverified.

The unsalted IVFC verifier checks bounded disjoint layers, master digest,
parent hash coverage, complete child blocks including the zero-padded final
block, and cancellation using bounded batch buffers. Standalone uncompressed
plain/CTR RomFS with a declared master digest is verified before extraction.
Independently generated XTS RomFS matching LibHac qualifies a new
rights-free NCA3, section-relative 512-byte XTS, standard IVFC read-only
extraction route with authenticated filesystem header and complete hash tree.
No XTS repack, compressed IVFC chain, Sparse or additional Indirect decoding
is claimed. The default compatibility profile and the capacity/preset guards
remain unchanged. The source-lock, raw digest and IVFC changes use only
synthetic fixtures for qualification.


## Stage 321-350: external-helper retirement

The hactool launch sites were removed rather than hidden behind default
feature flags. The pinned old binary remains in local QA only; historical
license notices remain. LibHac preserves the observed old-helper results.
The hacbuild last-sector capacity formula is grounded in the public upstream
source revision 6a37f1190da31af5314461a83f4b3ebf330e478b and independent
historical reference outputs. Full 32 GiB + 512 B native output matches
the previously verified hacbuild reference except the unsigned filler.
The default now excludes hacbuild; explicit compatibility remains for
unqualified custom presets. Standard CNMT edit accepts independently
verified plain, CTR, XTS and rights-managed CTR layouts, preserving the
original rights and storage geometry. No arbitrary Sparse/Indirect or
skip-layer-hash support is claimed without matching reference outputs.

## Stage 351-380: metadata edit integrity and narrower compatibility gaps

The external plaintext/XOR CNMT editor has been retired. It did not
rebuild the affected digest hierarchy. Four independent standard metadata
fixtures demonstrate exact native edit output and rejection of the previous
XOR result. Authenticated clear NCA3 headers are supported for extraction
and same-size CNMT edits; header representation is preserved. Unknown edit
layouts fail rather than publishing unverified data.

Standalone type-5 RomFS uses a separately validated clear hash prefix
and encrypted data layer. The full IVFC hierarchy is checked before file
extraction. Independent synthetic bytes qualify this bounded path; the
pinned LibHac binary did not process this reference. Arbitrary type-6,
SparseStorage and combined unknown extensions remain outside this scope.
The format investigation used Atmosphere-libs revision
75c688910baf76c0f5e62a3a7fe90bc0dc7f70a1; the requested pinned LibHac
source revision remained unavailable.

XCI KEKIndex accepts an explicit byte value, with independent hacbuild
references at 1 and 255 matching all three native output paths. Other
unqualified preset changes and out-of-scope layouts retain the optional
legacy builder.

Two paired real-package comparisons now qualify CTR-EX indexes whose
root includes the indirect metadata extent when every suffix mapping
is equivalent to ordinary section CTR. The validated suffix is removed
from the patch payload map. The bounded compressed layer permits only
its declared data/index extent plus exact 16 KiB end alignment, and
compressed-base overlays verify the full physical IVFC before extraction.
Both real pairs matched LibHac by relative path and SHA256 (500 RomFS
files, 10 ExeFS files). This qualifies those observed layouts, not all
possible storage compositions.


## Stage 381-410: integrity-safe fallback boundaries and verification throughput

A typed integrity mismatch now survives the native reader's error context
chain. CNMT, Control, Program and generic NCA extraction do not retry such
a failure with LibHac. Generic extraction preserves the raw file, while
metadata/Program extraction refuses publication. Valid but unqualified
layouts still use the existing compatibility backend: this is deliberately
not a claim that the remaining four LibHac dependencies have been removed.
The independent plaintext hash-type-None PFS0 and RomFS probes both failed
with the pinned helper, so no unsupported geometry was promoted. Metadata
fallback requires a unique bounded CNMT file and rejects reparse points;
Control output requires one bounded control.nacp.

Native metadata and NCA readers retain stable read-only source handles.
BKTR retains the original base/patch handles through verification and
extraction, rechecking identity/size/time before returning. Windows share
mode denies concurrent writes/deletes during these reads.

IVFC verification uses bounded digest windows (up to 1 MiB) and sequential
child reads (up to 2 MiB) instead of alternating source seeks per batch.
Large compressed-base overlays can use at most four independent contiguous
block ranges, after authenticating the entire parent level. Each range
verifies all of its blocks including the padded last block. The independent
synthetic benchmark checks exact read-byte counts, seek counts, corruption
at four positions, and pre-cancellation. No hash layer is skipped. The
additional worker memory is bounded; timings for retail compressed BKTR
are not inferred from a synthetic file benchmark.

XCI preset comparison additionally accepts independently verified full-line
semicolon/hash comments, case-insensitive field/section names and quoted
decimal values. Four opaque-payload references match all three native
creation paths. Duplicate fields, inline comments, changed encrypted
GameCard_Info fields and other unqualified presets remain conservative
fallback cases. SparseStorage and combined type-6 layouts remain
unqualified; independent valid layout fixtures are still required.
No new key handling or proprietary game extraction is introduced here.


## Stage 411-440: independently qualified sparse and historical read paths

The read-only NCA reader now handles a bounded single-section, rights-free
NCA3 SparseStorage layout with ordinary plain/CTR data and the standard
authenticated PFS0 or IVFC hierarchy. The mapping parser validates the
root, all leaf starts/ends, record counts, monotonic logical coverage,
physical extents and metadata separation before reading. Adjacent physical
runs and zero holes are coalesced. Physical mapping is applied before the
existing virtual-position section transform. The map is bounded to one
million records and 64 MiB of metadata, with a 64 GiB logical-size limit.
Compact archives may have a larger logical extent than their physical
length; only the read-only header entry point admits this case after the
separate physical region validation. Raw-copy/normalization/repack header
bounds stay strict. No arbitrary sparse/metadata-hash, multi-section or
compression combination is inferred from these observations.

Independent synthetic fixtures produced with Python and compared to the
pinned LibHac binary qualify eight sparse layouts (25 extracted files),
including a six-leaf map with 4,150 records, plus a compact 98,304-byte
archive with a 4,238,336-byte logical section (4 files). All logical bytes,
random reads, corruption and cancellation checks passed. Standalone
compact extraction was also compared within a bounded embedded region.
The generic metadata, Control and extraction entry points work with an
inert helper file; no actual external executable is needed on these paths.

Legacy NCA2 independently encrypted FS-header sectors use the observed
sector-zero tweak. Four plain/CTR PFS0 and RomFS fixtures match LibHac;
two malformed continuous-tweak variants are rejected. The new read-only
path checks FS header digests and nonoverlapping, declared extents.
Legacy raw-writing operations are not broadened.

The authenticated plain indirect overlay now reuses the validated virtual
mapping reader with an inert clear-span description. It has no CTR-EX
table and is compared against an independent modified full plain archive
and LibHac output. The bounded uncompressed Type-6 overlay uses the
existing validated CTR-EX span flags, verifies the whole IVFC image, and
matches the independent full-image bytes. LibHac rejected the Type-6
fixture, so this is source- and synthetic-image qualification, not
direct LibHac parity. Other Type-6 combinations remain unqualified.

XCI same-value duplicate fields also match hacbuild across all three
native creation paths. Conflicting duplicate values and changed encrypted
GameCard_Info fields remain unqualified. This batch does not embed new
secrets or introduce new proprietary key acquisition paths.

These new paths eliminate helper use for the tested layouts; the four
LibHac compatibility branches and optional hacbuild branch remain for
unqualified cases. No new retail-game merge/patch or emulator boot
claim is made. Performance measurement remains synthetic.


## Native-only checkpoint (Stage 4233+)

The production NCA decoder and Program extraction pipeline no longer
have any executable fallback. process::run_tool remains a rejecting
source-compatibility stub; the historical feature aliases do not enable
a process launcher. The only LibHac executable usage is in explicitly
ignored local QA reference comparisons, using a pinned independent
oracle outside tracked build inputs. The native decoder validates
self-contained indirect overlays against a zero-length base source,
supports authenticated mixed replacement/overlay RomFS trees in generic
indexed extraction, and rejects missing inherited data. Selected Program
rebuild remains strict about a single unambiguous RomFS. Unqualified
storage combinations and actual beta archives are not claimed universally
supported. The raw NCA or previously published output is preserved on
failure. Prior stage descriptions above record historical behavior.
