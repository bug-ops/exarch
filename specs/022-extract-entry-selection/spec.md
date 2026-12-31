---
aliases:
  - Extract Entry Selection
  - Strip Components and Entry Filters
  - EntrySelection and StripComponents
tags:
  - sdd
  - spec
  - extraction
  - security
  - parity
  - rust
created: 2026-11-06
status: implemented
updated: 2026-12-29
related:
  - "[[plan]]"
  - "[[tasks]]"
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[001-security-pipeline/spec]]"
  - "[[002-format-handlers/spec]]"
  - "[[003-config-api/spec]]"
  - "[[004-progress-tracking/spec]]"
  - "[[005-cli/spec]]"
  - "[[006-python-bindings/spec]]"
  - "[[007-node-bindings/spec]]"
  - "[[015-atomic-force-destination-swap-hardening/spec]]"
  - "[[019-verify-and-list-model/spec]]"
  - "[[020-reader-sink-and-in-memory-api/spec]]"
  - "[[021-create-staging-and-output-policy/spec]]"
---

# Feature: Extract Entry Selection and Path Stripping

> [!info] Metadata
> **Subsystem**: exarch-core / `config` (extraction options), `request` (`ExtractRequest`, `ListRequest`, `VerifyRequest`, `SinkExtractRequest`), `security` (`SafePath`, `ValidatorCore`), `inspection::landing`, `formats::{tar,zip,sevenz}`; surfaces in `exarch-cli`, `exarch-python`, `exarch-node`
> **MSRV**: Rust 1.100
> **Origin**: #967 (competitive parity research, P2). No prior request or `wontfix` found in open or closed issues.
> **Status**: implemented in the #981 batch PR; the pattern grammar was replaced by globs in #1024 (spec 023). The open questions are resolved in section 9; HOW is in [[plan]], the task list in [[tasks]]. Section 11 lists where the as-built behavior differs from the first plan.

> [!note] Working names
> `EntrySelection`, `PathRewrite`, `StripComponents`, `SkipKind::NotSelected` and `SkipKind::StrippedAway` are the shipped identifiers.

## 1. Overview

### Problem Statement

`extract` takes a whole archive or filters regular files by extension (`--allowed-extensions`, `SecurityConfig::allowed_extensions`). A caller cannot ask for one file or one subtree, cannot leave a subtree out, and cannot drop leading path components. The missing capability that hurts most is the last one: release tarballs usually wrap everything in one top-level directory (`project-1.2.3/...`), and every other archive tool has the idiom `tar --strip-components=1` to unwrap it. With exarch the caller must extract into a scratch directory, move the files, and delete the scratch directory. That sequence is slower, needs twice the disk, and is exactly the kind of glue code where path-handling mistakes happen.

Creation already has `-x/--exclude` and `--strip-prefix` (spec [[021-create-staging-and-output-policy/spec]]), so the asymmetry is visible in the product. The reference libraries all offer it: `python/cpython` `tarfile` (`members=`, `filter=`), `npm/node-tar` (`strip`, `filter`, a file list), `tenuo-ai/safe_unzip` (`only()`, `include_glob`/`exclude_glob`, `junk_paths`, a filter callback) and `bsdtar`/GNU `tar` (`--strip-components`, member arguments, `--include`/`--exclude`).

For a security-first library the feature is not a convenience layer on top of extraction. Stripping and flattening rewrite the name that the validation pipeline just approved, so a naive implementation reopens path traversal (`top/../x`, a name that becomes empty or `.`), makes link targets point somewhere else than the archive author intended, lets two entries collide on one landing, lets quotas diverge from what was actually written, and lets `verify && extract` gates lie about what `extract` will do.

### Goal

A caller states, in one validated value, which entries to extract and how many leading components to drop (or that paths are flattened); `extract`, `list` and `verify` interpret that value identically, every rewritten name is validated again as a first-class `SafePath`, and every entry that is not extracted is accounted for with the same rules as the existing extension allowlist.

### Out of Scope

- A glob engine in the #981 batch. It shipped afterwards (#1000, #1024): [[023-entry-selection-glob-patterns/spec]] replaces the grammar this spec first reused (`Exact`, `Prefix`, `Suffix`, `Path`; see [[021-create-staging-and-output-policy/spec]] FR-019 to FR-021) with `*`, `?`, positive classes and a whole-component `**`. Braces, negation and regular expressions stay refused. Where this spec names a pattern shape, the shape is the 023 `Shape` (anchored or floating).
- Regular expressions, and tar-style `s/old/new/` name transforms.
- A new overwrite policy. Collisions follow the existing `ExistingFiles {Skip, Overwrite, Refuse}` rules (and `--force` mapping to `Overwrite`); this spec adds no variant and no default.
- A caller-supplied filter callback in `exarch-core` or the bindings (see section 9, Q16: user code per entry cannot be modeled by `verify`).
- Rewriting link targets so that a link keeps pointing at the same archive entry after stripping.
- Changing creation (`--strip-prefix`, `-x`) in any way.
- Extracting entries by position or by archive index.
- Early termination of the archive scan once all named entries have been found (see NFR-005).

## 2. User Stories

### US-001: Unwrap a release tarball

AS A developer installing a release archive
I WANT `exarch extract project-1.2.3.tar.gz ./src --strip-components 1`
SO THAT the files land in `./src` directly, without a `project-1.2.3/` wrapper and without a scratch directory

**Acceptance criteria:**
```
GIVEN a TAR holding project-1.2.3/, project-1.2.3/README and project-1.2.3/src/main.rs
WHEN extract runs with strip 1 into an empty directory
THEN README and src/main.rs exist at the destination root, no project-1.2.3 directory exists, and the wrapper directory entry is reported as stripped away, not as an error
```

```
GIVEN the same archive and strip 1
WHEN verify runs with the same strip
THEN it reports the same landings that extract writes and the same refusals
```

### US-002: Extract only what I named

AS A script author
I WANT to extract one file or one subtree by archive path
SO THAT I do not write a 2 GiB archive to disk to read one configuration file

**Acceptance criteria:**
```
GIVEN an archive with a/b/c.txt and a/d.txt, and the include pattern a/b
WHEN extract runs
THEN a/b/c.txt is extracted (the pattern selects the subtree), a/d.txt is not, and files_skipped counts a/d.txt as not selected
```

```
GIVEN an include pattern that matches no entry
WHEN extract finishes scanning the archive
THEN it fails with a typed error that names the unmatched pattern, instead of reporting success with nothing extracted
```

### US-003: Leave a subtree out

AS A packager
I WANT an exclude pattern at extraction, with the grammar I already use for `create -x`
SO THAT I learn one pattern language and apply it in both directions

**Acceptance criteria:**
```
GIVEN an archive with src/ and docs/ and the exclude pattern docs
WHEN extract runs
THEN everything except docs and its subtree is extracted
```

```
GIVEN the include pattern src and the exclude pattern src/generated
WHEN extract runs
THEN src is extracted except src/generated (an exclude always wins over an include)
```

### US-004: A stripped name cannot escape

AS A user extracting an untrusted archive
I WANT a stripped, flattened or selected extraction to be exactly as safe as a plain one
SO THAT the convenience flag is never the way around the validator

**Acceptance criteria:**
```
GIVEN an entry named top/../../etc/x and strip 1
WHEN extract runs
THEN it is refused with the same PathTraversal error a plain extraction gives, before any write
```

```
GIVEN an entry named top/ and strip 1 (nothing remains after stripping)
WHEN extract runs
THEN the entry is skipped and counted, no write happens for it, and the destination root itself is not touched
```

### US-005: Predictable gates

AS A CI maintainer
I WANT `verify` and `list` to take the same selection and strip as `extract`
SO THAT `exarch verify a.tgz --strip-components 1 && exarch extract a.tgz out --strip-components 1` still means what it says

**Acceptance criteria:**
```
GIVEN any archive and any selection
WHEN verify and extract run with that selection
THEN every landing extract writes is a landing verify reported, and every refusal extract raises is a verify issue
```

### US-006: Same behavior in Python and Node.js

AS A binding user
I WANT `strip_components`, include patterns and exclude patterns on the extraction calls
SO THAT I do not shell out to `tar` for the common case

**Acceptance criteria:**
```
GIVEN a refused pattern or an out-of-range strip value
WHEN passed from Python or Node.js
THEN InvalidConfigurationError / INVALID_CONFIGURATION is raised with the setting named, as for exclude_pattern on create
```

## 3. Functional Requirements

### Selection and rewriting model

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | THE SYSTEM SHALL express entry selection as a typed, validated value `EntrySelection` holding zero or more include patterns, zero or more exclude patterns and the `PathRewrite`; the default selects every entry; the value SHALL be immutable after construction, built through the config builder, and live in `SecurityConfig` so that extract, list, verify and sinks share it | must |
| FR-002 | THE SYSTEM SHALL express path rewriting as a closed, `#[non_exhaustive]` enum (working name `PathRewrite`) with at least `Keep` (default) and `Strip(StripComponents)`; there SHALL be no `bool` flag and no `0` standing for "none" | must |
| FR-003 | `StripComponents` SHALL be a newtype that cannot hold zero or a value above the destination's maximum path depth; runtime values (CLI, Python, Node) SHALL enter through one `limit.rs`-style boundary function that refuses `0`, negatives, non-integers and out-of-range values as `InvalidConfiguration` naming the setting | must |
| FR-004 | Selection patterns SHALL be the same typed pattern value and the same parser as the creation exclude patterns (one grammar, one `TryFrom<&str>`, one `Display`); a refused shape SHALL be refused at construction with `InvalidConfiguration` and the pattern named; no unparsed string SHALL be stored | must |
| FR-005 | WHEN an entry is tested against a selection, THE SYSTEM SHALL match the pattern against the archive entry path after the same normalization landing uses (`./`, leading `/`, `\` separators and drive prefixes handled as extraction does) and before any stripping; matching SHALL compare raw path component bytes, so a non-UTF-8 name is matched, not skipped | must |
| FR-006 | An entry SHALL be selected if and only if it matches at least one include pattern (or there are none) and matches no exclude pattern; an exclude pattern SHALL always win; an anchored pattern SHALL select the named entry and its subtree ([[023-entry-selection-glob-patterns/spec]] FR-020) | must |
| FR-007 | Selection SHALL apply to every entry kind (file, directory, symlink, hardlink), not only regular files as the extension allowlist does; the allowlist SHALL keep applying, after selection, to the regular files that remain | must |

### Order of operations and validation

| ID | Requirement | Priority |
|----|------------|----------|
| FR-010 | THE SYSTEM SHALL process each entry in this fixed order: validate the original archive path (`SafePath`), then selection, then stripping, then validation of the rewritten path, then the extension allowlist, then quota. Without a rewrite the original path gets the full validation (traversal, absolute, banned components, depth, length, reserved names, placement through existing links); under `--strip-components` or `--flatten` it gets the name checks only (traversal, absolute, banned components, depth and component rules), with no lookup in the destination or the archive tree, and the rewritten path gets the full validation (#1439) | must |
| FR-011 | WHEN an entry is left out by selection or by the extension allowlist, THE SYSTEM SHALL refuse it, not skip it, if its name is unsafe (`../x.bin`) or if its would-be landing (the path the rewrite alone would give it, without the patterns) lies below a file or dangling symlink ([[002-format-handlers/spec]] FR-054). "Below" is judged against the destination as it stands: the pre-existing content plus every landing written so far. An entry the rewrite strips away has no landing and is not judged, and a written entry is judged by validating its landing; the parent directories a rewrite removes are never judged, so `tool/tool` and `tool/LICENSE` extract with strip 1 or flatten, also over an installed `tool`. A left-out entry is judged by its lexical checks plus the vetting of the parents of its would-be landing, not by a full validation of the original path; a directory the run cannot read below that is not a blocker, with or without `allow_symlinks` (#1455). A left-out directory entry whose landing is a destination symlink that leads outside is skipped, with or without `allow_symlinks`, as a left-out file entry there is; a default selection is vetted in full and still refuses an entry below such a symlink. A hardlink entry is materialized only after every other entry, so a hardlink entry standing at a parent of the would-be landing is not yet an existing file: the skipped entry is accepted, whereas a file entry there refuses it (#1439) | must |
| FR-012 | THE SYSTEM SHALL build the landing path of a rewritten entry only through the validated path constructor (`SafePath`); no code path SHALL hand a format handler, a sink or the host a stripped name that did not pass validation, so the failure mode "validated name, then stripped" is unrepresentable in the types | must |
| FR-013 | Stripping SHALL count components of the normalized path; the leading `./` and the root or drive prefix of an absolute name (when `allow_absolute_paths` is on) SHALL NOT count as components | must |
| FR-014 | WHEN stripping leaves no component (an entry with N or fewer components, `top/` with strip 1, a name that becomes empty or `.`), THE SYSTEM SHALL skip the entry, count it as stripped away, perform no write and create no directory for it, and SHALL NOT treat the destination root as an entry's landing | must |
| FR-015 | WHEN the original name passes (FR-010) but the rewritten path does not (a re-check failure), THE SYSTEM SHALL refuse it with the typed error validation would raise for that name on its own | must |
| FR-016 | THE SYSTEM SHALL apply the same ordered rules in TAR (all codecs), ZIP and 7z, and in every destination (`HostTarget`, `MemorySink`, caller-owned `EntrySink`) | must |

### Collisions

| ID | Requirement | Priority |
|----|------------|----------|
| FR-020 | WHEN two entries map to one landing path after rewriting, THE SYSTEM SHALL apply the existing duplicate rules unchanged: under `ExistingFiles::Skip` the first entry wins and the later one is skipped and counted as a duplicate; under `Overwrite` (CLI `--force`) a later file replaces an earlier one where the kinds allow; under `Refuse` an occupant created by the same run is skipped as a duplicate and any other occupant is refused with `DestinationOccupied`; and the existing refusals (a file over a directory or symlink, a symlink over a directory or over a symlink with another target, a hardlink over anything); a symlink over a file replaces it under `Overwrite` ([[003-config-api/spec]] section 6, #1441, #1493); hardlink entries are placed in the second pass, after every file entry, so under `Skip` and `Refuse` a file entry on the same landing wins over a hardlink listed before it and the hardlink counts as a duplicate (`[file t, hardlink x->t, file x]` ends with `x` holding the file) (#1508) | must |
| FR-021 | Collision detection SHALL operate on the landing path under the destination's `PathModel` (case-insensitive component comparison for `Portable`), so `a/X` and `b/x` collide whenever the destination would treat them as one name; for the ambiguity of a hardlink target (FR-032) extraction on the host decides "one place" by file identity, while `list`, `verify` and the sink decide it by their `PathModel` (#1517); a destination-bound listing and `check_destination` fold names as the destination volume does, one without a destination is unchanged (#1641); CI SHALL run the core and CLI tests on a case-sensitive APFS volume as well as on the default one (#1647) | must |
| FR-022 | THE SYSTEM SHALL decide collisions on the rewritten path, never on the original, in `extract`, `list`'s landing projection and `verify` alike, so all three agree on which entry "wins" | must |

### Links

| ID | Requirement | Priority |
|----|------------|----------|
| FR-030 | THE SYSTEM SHALL NOT rewrite symlink target text; a symlink SHALL be validated at its rewritten landing with its original target, so a link whose target resolved inside the archive only because of the stripped prefix (`top/link -> ../other/x`, strip 1) is refused as `SymlinkEscape`, never silently re-pointed | must |
| FR-031 | A hardlink target is an archive entry path; THE SYSTEM SHALL map it through the same selection and rewriting as entry names (an absolute target has its root or drive prefix dropped first, with or without a selection, where `allow_absolute_paths` is on, and a target then absent from the destination is `HardlinkTargetAbsent` (#1550), and keeps it, to be refused by the path policy, where it is off, #997), and SHALL validate the mapped target as a `SafePath`; without a selection, a `..` in a link target is resolved through the real tree; under `--include`/`--exclude` with names kept, a hardlink target with `..` SHALL be resolved first and the location it lands at matched against the patterns: a left-out landing is `HardlinkTargetNotExtracted`, an escape wins over the selection, and for an unresolvable target (001 FR-046) the lexical normal form is matched only to pick the refusal, never to accept; under `--strip-components` a `..` target SHALL be refused as `PathTraversal` (under `--flatten` every link is refused earlier as `LINK_POLICY`); `list` and `verify` judge the second pass from the first pass's plan, as `extract` does (#1479); a root or prefix target is refused by the path policy where absolute paths are not allowed; empty and NUL targets keep their plain typed errors | must |
| FR-032 | WHEN a hardlink's target was not written by the run, THE SYSTEM SHALL refuse the hardlink: a hardlink target must be a file written by the run itself, and a file already in the destination is never a target, with or without a strip, in every `ExistingFiles` mode and also when the target is reached through a symlink hop; the verdict is `ArchiveError::InvalidArchive` (`Malformation::HardlinkTargetAbsent`, sub-code `LinkTarget`) when no archive entry writes or leaves out the target (the target is missing from the archive, or only the destination holds something there), and `Violation::HardlinkTargetNotExtracted { link, target }` (sub-code `LinkTarget`) when the target is excluded by selection, stripped away or flattened; when an entry of any kind that the selection leaves out lands at the target's place, also when only an archive symlink leads there, whatever stands in the destination at that place (a file the extension allowlist leaves out gives `HardlinkTargetExtensionSkipped`, which also wins where such a file and an unselected entry share a landing, [[001-security-pipeline/spec]] FR-062, #1619, #1632; the lookup through archive symlinks has an internal bound, past which a target left out behind links is reported as `HardlinkTargetAbsent`); or when its file entry is in the archive and admitted but not written because `ExistingFiles::Skip` kept what already occupies the place, a file or a directory (a case only extraction can see: `list` and `verify` cannot know the destination and accept it); a carrier is a file entry only, so a symlink or hardlink entry that `Skip` kept is no carrier and a hardlink to it is `HardlinkTargetAbsent`; a directory, FIFO or file that stands in the destination and that no entry writes (no carrier entry in the archive, also after a strip) is `HardlinkTargetAbsent`, unless a left-out entry lands there, in `extract`, `list`, `verify` and the sink (never `HardlinkTargetNotRegular`, which is kept for a non-regular, non-directory target the run itself created); a hardlink target that an archive entry makes a directory, named or implied by the path of any admitted entry, is `HardlinkTargetDirectory` in `extract` (in place, `--atomic`), the sink, `list` and `verify`, independent of the destination and also when the destination already holds that directory (an implied directory included), while `HardlinkTargetAbsent` stays for a node no entry writes (#1500); an admitted entry that names or implies the target as a directory wins over a skipped file carrier, since only file entries are carriers, while two file entries on the target stay ambiguous (#1527); a target that resolves through a symlink to the destination itself (`f -> .`) is `HardlinkTargetDirectory`, not `PathTraversal`; the two rules differ only in whether a file entry for the target exists in the archive (carrier present and skipped: `NotExtracted`; no carrier: `Absent`), for example with the destination holding the directory `c` and `Skip`, entries `[file c, hardlink a -> c]` give `HardlinkTargetNotExtracted`, while with the destination holding the directory `a`, strip 1 and entries `[hardlink a/a -> a/a]` give `HardlinkTargetAbsent`; a target whose file entry the extension allowlist left out is `Violation::HardlinkTargetExtensionSkipped` instead of `HardlinkTargetAbsent` ([[001-security-pipeline/spec]] FR-062, #1556); the target is matched by its normalized landing, so a `./`-spelled target resolves to the same written path as its plain spelling; a hardlink whose target, or a symlink on the way to it, is a place where two entries collided under a rewriting selection SHALL be refused with `Violation::HardlinkTargetAmbiguous` (sub-code `LinkTarget`), by the rules of "Hardlink target collisions" below (#1517); the hardlink pass runs in archive order, so a hardlink target that is itself a hardlink must precede its dependent, and a forward one is `HardlinkTargetAbsent`, while a symlink target, earlier or later, that resolves to a written file is accepted; `extract`, the in-memory sink, the `list` preview (`dispositions`) and `verify` SHALL give the same verdict ([[019-verify-and-list-model/spec]] FR-065, #1090, #1167, #1487, #1488, #1491, #1492, #1495); it SHALL NOT create a dangling hardlink, a copy of data it did not extract, or a link to a path outside the extraction; where the host folds names (macOS, Windows), a target spelled in another case or normalization than its entry gets the same verdict past the run record and over an existing destination: a folded directory (named or implied) is `HardlinkTargetDirectory`, a folded written file passes only when the opened target is the very file of the written spelling (`IdentityCheck::Same`), a folded file claimed but not written is `HardlinkTargetNotExtracted`; on a volume without file identity such a variant is refused (#1501, #1511); on a case-sensitive macOS destination volume extraction, in place or staged, judges a target the run did not write as spelled by the volume's case rule, as `check_destination` does, so a name in another case neither makes the target a directory nor counts as left out, while symlink following and self-link detection keep the host rule; a case-folding volume mounted below such a destination is judged by the destination root's rule in extraction (#1675); `ListedArchive::check_destination` SHALL refuse a hardlink whose target the run does not write before anything is written ([[005-cli/spec]] FR-130, which lists the callers this covers, #1654); known limits: a hardlink to a file without owner read is extracted only while the run holds its target ([[001-security-pipeline/spec]] FR-065, #1652), and `verify` can pass a hardlink that a case-sensitive destination refuses ("Hardlink target collisions" below, #1669) | must |
| FR-033 | In-archive link projection (`VirtualTree::project_landing`) and placement checks SHALL run on rewritten landing paths, so an entry placed beneath a symlink is judged where it would really land | must |

### Hardlink target collisions (FR-032)

Collisions are tracked only when hardlinks are allowed and the selection rewrites paths (`strip`; under `flatten` every link is refused earlier). Without a rewrite a repeated name is a duplicate, handled by the existing-files policy. A hardlink is refused as ambiguous when two entries collided on its target, or on a symlink its target resolves through (#1517); on a name-folding host that symlink is matched under folded names, the first spelling winning (#1613).

| Arriving entry | Meets a file | Meets a symlink |
|---|---|---|
| File | Collision | Collision |
| Hardlink | Collision | Collision |
| Symlink | Collision | Collision, unless both have the same target text |

- A directory entry never collides. "A file" includes one made by an earlier hardlink entry.
- A hardlink that lands on its own target, or on the place that target resolves to through the archive's symlinks, repeats the content it finds and does not collide. So the snapshot shape `v1/a`, `v2/a -> v1/a`, `v3/b -> v1/a` extracts under strip 1. In `extract` the same holds through a symlink that already stands in the destination (`s -> .`, and a hardlink `x -> s/x` after the strip), followed under the containment rules of the hardlink pass; a path that cannot be followed or leads elsewhere still counts. This concerns `--strip-components` only, since `--flatten` refuses every link, and an in-place extraction only, since a staged one starts empty. The destination is asked only about a contested landing (already claimed, or shared by several pending hardlinks). `list`, `verify` and the sink have no destination and mark such a place, so there they refuse what `extract` accepts, an exception to the common verdict of FR-032 (#1533). Because they fold names by the host rule, on a case-sensitive volume of macOS or Windows they can also pass a hardlink whose target differs from its own path only in case, which extraction into that volume refuses (#1535). A target spelled in another case than the link's landing is the link's own, and does not collide, where the host folds them to one name and the destination opens both as one file; without a destination (`list`, `verify`, the sink), where they are folded and no symlink entry claims that landing under any spelling, an absent target still being refused (#1535, #1661).
- Extraction decides whether two names are one place by file identity, so a case-insensitive mount is covered wherever the volume gives stable file ids, and names that differ only in case extract on a case-sensitive volume. It also refuses on the exact spelling alone, before the target is opened.
- `list`, `verify` and the sink have no destination and fold names by their `PathModel`: on macOS and Windows they may refuse what a case-sensitive volume accepts, and can also pass a hardlink whose target differs only by case that extraction to such a volume refuses (#1669), and on Linux they cannot see a case collision.
- A new file the run creates is never marked by an earlier entry of the same identity (the volume may reuse a freed one), a replacement inherits the mark, and replacing or skipping a file the run did not make is not a collision.
- A collision that only the second pass can see (by identity, after an earlier hardlink already copied from that place) refuses the earlier link. In place that link stays written, as after any second-pass failure; `Atomic` staging discards it.
- A failed identity lookup while marking stops the run with `ArchiveError::Io`; an opened target without a file id while marks by id exist is refused as ambiguous. On a volume without file ids, or past the run-record budget, only exact spellings are certain to be found. Marks do not count against that budget; `max_file_count` bounds them.

### Quotas, skips and reporting

| ID | Requirement | Priority |
|----|------------|----------|
| FR-040 | An entry skipped by selection or stripping SHALL NOT be charged to `max_total_size` or `max_file_size`, SHALL create no directory, and SHALL be counted in `files_skipped`, whatever the destination state; for `max_file_count` it SHALL be charged exactly as an allowlist-skipped entry is, which since #1038 is: every entry, skipped ones included, is charged once to `max_file_count` by extract, `list` and `verify` alike (`list` and `verify` charge the count alone, never the size) | must |
| FR-041 | `SkipKind` SHALL gain distinct kinds for "not selected" and "stripped away" (working names `NotSelected`, `StrippedAway`), so `ExtractionReport::skipped`, CLI `--json` `skipped_by_kind` and both bindings can tell them apart from `Duplicate` and `ExtensionNotAllowed` | must |
| FR-042 | WHEN a compressed TAR is extracted, THE SYSTEM SHALL bound the decode of entries skipped by selection or stripping exactly as it bounds allowlist and duplicate skips: past `max_file_size` and `max_total_size`, skipped data SHALL NOT decode to more than `max_compression_ratio` times the compressed input read so far, else `ZipBomb` with scope `SkippedEntries` ([[002-format-handlers/spec]] FR-053, #863); an archive that extracts without a selection SHALL NOT be refused because of it | must |
| FR-043 | WHEN an `include` pattern matches no entry in the whole archive (also an empty one), THE SYSTEM SHALL fail after the full scan and before the hardlink pass, with no pre-pass, so that a second-pass hardlink refusal of FR-032 never wins over it while a first-pass refusal of any entry (including the link's own name, routing, policy, count and escape checks) comes first, in `extract`, the sink, `list` and `verify` alike; the second pass then refuses in archive order: not extracted, ambiguous by exact spelling, absent, directory, ambiguous by identity or through a symlink (such a target exists, so the two verdicts before it cannot apply), not regular, parent vetting, copy (#1489, #1517), with the top-level `ArchiveError::UnmatchedInclude { patterns }` naming every unmatched pattern (FFI kind `InvalidConfiguration`, setting `entry_include`); the error SHALL be wrapped in `Partial` when entries were written; `Atomic` staging SHALL roll back; `list` fails with it in `ListMode::Strict` only (the verify pre-flight does not), and `verify` still reports it as an archive issue (#1033) | must |
| FR-044 | An exclude pattern that matches nothing SHALL NOT be an error | must |
| FR-045 | Progress callbacks SHALL report skipped entries (selected-out or stripped) as skipped, not as processed, and the entry counts the callback sees SHALL stay consistent with `ExtractionReport` | should |

### `list` and `verify`

| ID | Requirement | Priority |
|----|------------|----------|
| FR-050 | `ListRequest` and `VerifyRequest` SHALL accept the same selection and rewrite value as extraction and SHALL interpret it with the same code; there SHALL be no second implementation of matching or stripping | must |
| FR-051 | `ArchiveManifest::landing_paths` and `landings` SHALL project through the selection and rewrite stored in the manifest (never one taken from the config argument): entries not selected and entries stripped away SHALL be omitted, and every other landing SHALL be the rewritten path ([[019-verify-and-list-model/spec]] FR-060) | must |
| FR-052 | `verify` SHALL report as issues every refusal `extract` raises for the same selection (traversal after stripping, link escape, hardlink to a non-extracted target, collisions that fail, placement conflicts, over-long landings, landings too deep through a symlink, [[001-security-pipeline/spec]] FR-010), so a passing `verify` with a selection never precedes a failing `extract` with it, apart from the destination-dependent cases of "Hardlink target collisions" above (names are compared by the host rule, #1669) and links only the destination holds | must |
| FR-053 | `list` SHALL let the caller tell which entries a selection would extract and where each would land: `ArchiveManifest` stores the selection it was listed with (`selection()`), and `ArchiveManifest::dispositions(&SecurityConfig)` yields each entry with `Disposition::{Extract(LandingPath), Skip(SkipKind), Refuse}`, where `Refuse` is an entry that validation or policy refuses or that cannot be placed (#1036); the config supplies only limits and policies, as for `landing_paths`, never the selection; `ArchiveManifest::total_size()` keeps counting every entry; every scanned entry is still charged to `max_file_count` | must |
| FR-054 | `verify` SHALL judge every entry, selected or not, as `extract` does: the original path as in FR-010 and, for a left-out entry, the would-be landing as in FR-011; unselected entries SHALL NOT produce link, placement or collision findings of their own, and the target of a left-out link is never read, so an oversized stored ZIP or 7z target there is no error ([[001-security-pipeline/spec]] FR-046, #1450) | must |

### Flatten

| ID | Requirement | Priority |
|----|------------|----------|
| FR-060 | `PathRewrite` SHALL offer a `Flatten` variant that lands each regular file under the destination root by its final component only; it SHALL be mutually exclusive with `Strip` by construction (one enum, not two fields) | must |
| FR-061 | Under `Flatten`, a collision SHALL be detected on the final component under the destination's `PathModel` (Unicode case-folded comparison, as FR-021 requires for `Portable`) and SHALL follow FR-020; a flatten collision is reported as `Duplicate`, with no extra skip kind | must |
| FR-062 | Under `Flatten`, directory entries SHALL be skipped and counted as `StrippedAway`; symlink and hardlink entries that are selected SHALL be refused with `Violation::LinkUnderFlatten { kind, name }` (sub-code `LinkPolicy`), never skipped silently and never created with a target written for the original layout | must |

### Surfaces

| ID | Requirement | Priority |
|----|------------|----------|
| FR-100 | THE CLI `extract`, `list` and `verify` SHALL take `--strip-components <N>`, repeatable `--include <PATTERN>`, repeatable `--exclude <PATTERN>` and `--flatten` (which conflicts with `--strip-components` at the clap level, exit 2), parsed once after clap into the typed values; `<N>` is an `i64` so that `0` and negatives reach the core boundary function; a refused pattern or value SHALL exit `1` with the JSON envelope (`setting` named: `entry_include`, `entry_exclude`, `strip_components`) and write nothing | must |
| FR-101 | THE CLI SHALL NOT take positional member arguments in this spec (the positional `OUTPUT_DIR` already follows the archive; section 9, Q14) | must |
| FR-102 | THE CLI `--json` output for `extract` SHALL expose the new skip kinds (`not_selected`, `stripped_away`) in `skipped_by_kind`, and its text output SHALL print them in the skip breakdown by kind (the formatter does not know the selection, so it names no pattern); `list` SHALL add `  [lands at <path>]` (only when it differs from the name) or `  [skipped: <kind>]` to the text and a `disposition` object (`{"action":"extract","landing":..}` or `{"action":"skip","kind":..}`) to `--json`, only when a selection flag is given; `verify` prints no per-entry rows and carries no disposition, it reports an unmatched include and a hardlink to a non-extracted target as issues | must |
| FR-103 | `extract --atomic` SHALL apply selection and rewrite inside the temporary tree, so only selected and rewritten entries are committed; an unmatched include pattern (FR-043) SHALL roll back and commit nothing | must |
| FR-104 | The selection SHALL live in `SecurityConfig` for the bindings too, so extract, list, verify, memory and callback extraction share it: Python `SecurityConfig.add_include_pattern`, `add_exclude_pattern`, `with_strip_components(int)`, `with_flatten(bool=True)` and the properties `include_patterns`, `exclude_patterns` (list setters; an empty list is allowed, not refused), `strip_components` (`int | None`), `flatten`; Node `addIncludePattern`, `withIncludePatterns`, `addExcludePattern`, `withExcludePatterns`, `withStripComponents(number | null)`, `withFlatten(boolean)` with the matching getters (all Node builders are `with*` since #1010, see [[007-node-bindings/spec]] FR-120); strip and flatten are one core `PathRewrite`, so the last call wins (`withFlatten(false)` and `strip_components = None` each remove only their own choice, through core `EntrySelection::with_strip` and `with_flatten`; the include and exclude lists are replaced through `with_include_list` and `with_exclude_list`, #998); a refused value is `InvalidConfigurationError` / `INVALID_CONFIGURATION` naming the setting; an unmatched include carries the patterns (`unmatched_patterns` in Python, `unmatchedPatterns` in Node, also through `PartialExtraction`; the Python attribute was `patterns` before #1009); `ArchiveManifest` exposes dispositions, computed once at listing time under the `SecurityConfig` of that call (Python `dispositions` is an attribute, no longer a method taking a config, a list of `ExtractDisposition` (`action == 'extract'`, `path`, `landing`) or `SkipDisposition` (`action == 'skip'`, `path`, `kind`), the common base `EntryDisposition` carrying `action`; Node `dispositions` as `{ action: 'extract', path, landing }` or `{ action: 'skip', path, kind }`, replacing the former `kind`/`reason` pair; the discriminant is core `DispositionKind`, #1009, #1010); an entry the validation refuses is not reported; both parse through the core boundary functions and build errors from `ArchiveError::into_ffi_message()` | must |
| FR-105 | Python and Node SHALL document the order of operations (FR-010) and that matching is on the pre-strip path | must |
| FR-107 | WHEN `Staging::AtomicReplace` is requested with a selection other than the default or with a rewrite other than `Keep`, THE SYSTEM SHALL refuse it in `exarch-core` as `InvalidConfiguration` with setting `EntrySelection` and problem `NotSupported`; CLI and bindings SHALL add no check of their own | must |
| FR-106 | The `skills/exarch-cli/SKILL.md` skill SHALL be updated in the same change, verified against the running binary | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Security | Selection, stripping and flattening are not security boundaries and SHALL add no way to produce an unvalidated landing: the only constructor of a landing path is the validated one (FR-012), proven by types, not by a comment or a test |
| NFR-002 | Security | An archive that extracts without a selection and is refused under selection SHALL be refused with the typed error of its cause, never with a generic I/O error; the new feature SHALL NOT be able to turn a refused entry into an accepted one (a refused original path stays refused under any selection). Under `--strip-components` or `--flatten` this holds for the name checks and for the landing, not for the parent directories the rewrite removes: an archive with `a/d` (file) then `a/d/b` is refused without a rewrite and accepted under flatten (`d`, `b`), with every landing inside the destination (#1439) |
| NFR-003 | Security | Bindings add no security logic: type mapping, error conversion and boundary validation (range of an integer, pattern parse) only |
| NFR-004 | Performance | An entry that selection leaves out SHALL cost no write, no hash, no per-entry allocation beyond what the allowlist skip costs today, and no extra decode: ZIP and non-solid 7z skip an unselected entry without decoding its data; a compressed TAR must decode the stream to reach the next header (no seek in gzip, bzip2, xz or zstd) but SHALL discard the bytes through the ratio-bounded skip path (FR-042), not copy them |
| NFR-005 | Performance | THE SYSTEM SHALL scan the whole archive even when every named entry has been found: the rest of the archive is still validated (hidden entries, ambiguous TAR headers, ZIP structure), because `verify && extract` must mean the same archive was judged. An opt-in early exit is an open question, not a default |
| NFR-006 | Performance | With the default selection (`All`) and `Keep`, extraction throughput SHALL NOT regress by more than 10% against the previous baseline in `.local/testing/benchmarks.md` (constitution VI); the unselected path SHALL be within 10% of the allowlist-skip path on the same fixture |
| NFR-007 | Compatibility | Defaults SHALL leave every existing extraction byte-for-byte unchanged. New `ExtractionOptions`/config fields, `SkipKind` variants and request methods are additive on `#[non_exhaustive]` types; the CHANGELOG records the new public items |
| NFR-008 | Determinism | Given the same archive and the same selection, `extract`, `list`, `verify` and every sink SHALL produce the same set of landings and the same refusals, in the same order of precedence |
| NFR-009 | Maintainability | One matcher and one rewrite function SHALL serve all formats and all three operations (DRY); format handlers SHALL call it through the existing per-entry gate and SHALL NOT embed their own copy |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `EntrySelection` (working) | Validated include and exclude pattern lists; default selects everything | `include`, `exclude`; `selects(&NormalizedPath) -> Selected` |
| `EntryPattern` (formerly the creation `ExcludePattern`, renamed in #1041) | One parsed pattern; opaque glob value since #1000 ([[023-entry-selection-glob-patterns/spec]]) | `TryFrom<&str>`, `Display`, `matches(&Path)`; was `Exact`, `Prefix`, `Suffix`, `Path` |
| `PathRewrite` (working) | Closed enum for how a validated path becomes a landing | `Keep`, `Strip(StripComponents)`, `Flatten` |
| `StripComponents` (working) | Newtype: 1 up to the maximum path depth; never zero | boundary parse from `u64`/`i64` |
| `Selected` (working) | Result of testing an entry: extract it, or leave it out for a stated reason | `Extract`, `Skip(NotSelected \| StrippedAway)` |
| `SkipKind` | Existing `#[non_exhaustive]` enum of skip reasons | adds `NotSelected`, `StrippedAway` |
| `SelectionError` (working) | Typed error for an include pattern that matched nothing, a hardlink whose target was not extracted | unmatched patterns; link and target paths |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Strip 1 and an entry `top/` | Skipped, counted as stripped away; destination root untouched (FR-014) |
| Strip 1 and a top-level file `README` | Skipped, counted as stripped away, not an error (as `tar --strip-components` does); there is no strict mode, section 9, Q4 |
| Strip 2 and an entry `a/b` (exactly N components) | Skipped as stripped away |
| Strip N larger than any entry | Every entry skipped; extraction reports success with nothing extracted; a boundary value above max path depth is refused at construction |
| `top/../x` and strip 1 | Refused as `PathTraversal` by validation of the original name, before selection and stripping (FR-010) |
| `./top/x` and strip 1 | `./` does not count; lands at `x` (FR-013); bsdtar and GNU tar count it and give `top/x`; deliberate difference, pinned by a test |
| ZIP entry `top\x` | Normalized to `top/x` before matching and stripping |
| Absolute `/top/x` with `allow_absolute_paths`, strip 1 | Root prefix not counted; lands at `x` |
| Hardlink `l` to the absolute target `/top/orig`, `allow_absolute_paths`, strip 1, both selected | The target is mapped like the entry `/top/orig`: `l` hardlinks `orig` at the destination; without `allow_absolute_paths` it is refused as before |
| `a/x` and `b/x` with strip 1 | Both map to `x`; under `Skip` (the default) first wins and the second is a counted duplicate, whereas bsdtar overwrites; `Overwrite` (`--force`) replaces; under `Refuse` the second is a counted duplicate too, because this run created the first (FR-020) |
| `a/X` and `b/x`, strip 1, `Portable` model | Collide (FR-021) |
| Strip 1, `p/A`, `q/A`, hardlink `h -> p/A` (also file and symlink, or two hardlinks, on one place) | Refused `HardlinkTargetAmbiguous` (FR-032, #1517) |
| Strip 1, `[dir p/x, file q/x skipped, hardlink -> x]` or the directory implied | `HardlinkTargetDirectory`; `[dir, file, file]` stays `HardlinkTargetAmbiguous` (#1527) |
| Directory entry `top/` stripped away, files below it remain | Files land under the root; implicit parent directories are created as extraction does today |
| Select `top/sub/file` only | `top/sub` is created as an implicit parent; explicit directory entries of the ancestors that are not selected are not applied, so their recorded modes are not set |
| Symlink `top/link -> ../other/x`, strip 1 | Refused as `SymlinkEscape`; target text is never rewritten (FR-030); bsdtar creates the link, deliberate difference |
| Symlink `top/bin/t -> ../lib/x`, strip 1 | Lands as `bin/t -> ../lib/x`, resolves to `lib/x` inside the destination; accepted if `allow_symlinks` |
| Hardlink `top/l` to `top/orig`, only `top/l` included | Refused; target not extracted (FR-032) |
| Hardlink to a file that stands in the destination but is not in the archive, with or without a strip | Refused `InvalidArchive`/`HardlinkTargetAbsent` (FR-032, #1487, #1491) |
| Hardlink to an archive file entry skipped under `ExistingFiles::Skip` because the destination already holds a file or directory there | Refused `HardlinkTargetNotExtracted` in `extract`; `list` and `verify` accept (FR-032, #1495); a skipped symlink or hardlink carrier gives `HardlinkTargetAbsent` |
| Hardlink `a -> b` listed before `b` is a hardlink to `c` | Refused `HardlinkTargetAbsent`; with the entries swapped it is accepted (FR-032, #1492) |
| Hardlink `top/l` to `top/orig`, strip 1, both selected | `l` hardlinks `orig` at the destination |
| Hardlink whose target is exactly the stripped wrapper `top` | Refused: target stripped away |
| Include `a/b` matches no entry | Typed error after the scan, naming the pattern; `--atomic` commits nothing (FR-043, FR-103) |
| Exclude matches nothing | No error (FR-044) |
| Include of bare name `README` | Matches a component named `README` at any depth, as a create exclude does; use `Path` form (`top/README`) to anchor |
| Unselected entry whose would-be landing is under an existing file or dangling symlink | Refused, not skipped (FR-011); parents removed by strip or flatten are not judged |
| Compressed TAR whose unselected entries inflate far past the ratio | `ZipBomb`, scope `skipped entries` (FR-042) |
| Entry whose data is skipped in a solid 7z block | The block is still decoded as a whole (needs `allow_solid_archives`); skipped entry data is not written |
| `--atomic --force` (`Staging::AtomicReplace`) with a non-default selection or strip | Refused in core as `InvalidConfiguration{EntrySelection, NotSupported}` before the archive is opened (FR-107) |
| `verify` with a selection on an archive `extract` would refuse | `verify` reports the refusal (FR-052) |
| `list` with a selection | Every scanned entry is charged to `max_file_count`; the caller can see which entries extract (FR-053) |
| Selection together with `--allowed-extensions` | Selection first, then the allowlist on the remaining regular files; an entry out for either reason is counted once, under the first reason that applied |
| Non-UTF-8 entry name and a pattern | Matched by raw bytes (FR-005) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Differential test against `bsdtar` and GNU `tar` on a crafted corpus (wrapper directory, `./` prefixes, N or fewer components, hardlinks, symlinks, duplicate names after stripping): set of extracted files under `--strip-components N` | identical to `tar`, except where this spec deliberately differs and the plan names it |
| SC-002 | Differential test against `cpython` `tarfile` `members=` and `node-tar` `strip`/`filter` on the same corpus | same extracted set for the same selection |
| SC-003 | Landing parity: for every fixture and selection, the landings `extract` writes equal `landing_paths` output and every `extract` refusal is a `verify` issue (TAR, ZIP, 7z, `MemorySink`) | 100%, as differential tests |
| SC-004 | Quota parity with the allowlist: a selected-out entry is not charged to `max_total_size`, `max_file_size`, creates no directory, counts toward `max_file_count` (regression tests mirroring #831, #846) | pass for TAR, ZIP, 7z |
| SC-005 | Decode bound: `.tar.gz` of 200 MiB of zeros, include of one small file, default limits | `ZipBomb` scope `skipped entries`, as the allowlist fixture; passes with the ratio raised |
| SC-006 | Path-safety regression: every existing traversal, symlink and hardlink fixture, re-run under strip 1 and under an include, | never accepts a name the plain run refuses |
| SC-007 | Fuzzing: the existing extraction fuzz target gains a selection and strip input | no panic, no write outside the destination, in the project's standard fuzz duration |
| SC-008 | Throughput | default-path regression at most 10%; unselected path within 10% of the allowlist skip on the same fixture |
| SC-009 | Binding parity: the same selection yields the same extracted set and the same typed error in CLI, Python and Node tests | pass |

## 8. Agent Boundaries

### Always (without asking)
- Run `rust-security-maintenance` after any change; this feature touches path validation, link handling and quotas
- Live-test the critical paths of `continuous-improvement.md` (path traversal, symlink and hardlink validation, quota and ratio, `--atomic`) under strip and selection before a PR
- Reuse the create pattern parser and the existing duplicate, skip and landing machinery instead of adding parallel ones
- Keep all logic in `exarch-core`; bindings only map types
- Update `specs/` through the `rust-agents:sdd` agent in a dedicated worktree, `CHANGELOG.md`, doc comments with `# Examples`, and `skills/exarch-cli/SKILL.md`

### Ask First
- Adding a glob syntax beyond the grammar of [[023-entry-selection-glob-patterns/spec]]
- A caller-supplied filter callback
- An overwrite-policy enum
- Early termination of the archive scan
- Rewriting symlink targets
- Positional member arguments on the CLI

### Never
- Build a landing path from a stripped or flattened string without passing it through `SafePath` validation
- Strip, flatten or select before the original path has been validated
- Represent "no stripping" as `0` or any rewrite choice as a `bool`
- Create a hardlink to a target that was not extracted
- Charge or decode skipped entries differently from the extension allowlist
- Let `verify` or `list` use a different matcher than `extract`
- Add security logic to a binding

## 9. Resolved Questions

All sixteen questions from the research draft were resolved by the user's approval of the planned defaults, 2026-11-06. [[plan]] section 1 carries the consequences.

| Q | Question | Resolution |
|---|----------|-----------|
| Q1 | Where the value lives | `SecurityConfig::selection` (FR-001) |
| Q2 | Match point | Normalized original path, before stripping (FR-005) |
| Q3 | Include matching nothing | Typed error after the full scan, no pre-pass (FR-043) |
| Q4 | Entry fully consumed by stripping | Counted skip `StrippedAway`; no strict mode (FR-014) |
| Q5 | `./` and root as components | Not counted (FR-013); the differential corpus records any bsdtar or GNU difference |
| Q6 | Hardlink to unselected or stripped target, or to a file the run did not write | Refused (FR-032): `HardlinkTargetNotExtracted` for an excluded target or a file carrier skipped under `ExistingFiles::Skip`, `InvalidArchive`/`HardlinkTargetAbsent` when no entry writes or leaves it out (FR-032) (also a skipped link carrier, or a destination directory or non-file); a pre-existing destination file is never a target (user decision, #1487); no closure |
| Q7 | `Staging::AtomicReplace` with a subset | Refused in core (FR-107) |
| Q8 | Flatten in this spec | Yes; FR-060 to FR-062 are `must`, implemented last |
| Q9 | Links under Flatten | Refused with a typed error (FR-062) |
| Q10 | Collision default | Existing `ExistingFiles` rules; no new default (FR-020) |
| Q11 | Pattern case sensitivity | Case-sensitive on every host, as the create matcher |
| Q12 | Shape of the `list` disposition | `ArchiveManifest::dispositions(&SecurityConfig)` (the config supplies limits and policies only); the manifest stores its selection; `total_size()` counts all entries (FR-051, FR-053) |
| Q13 | `verify --check-integrity` on unselected entries | Decoded and checked too |
| Q14 | CLI member form | `--include`, `--exclude`, `--strip-components` only; no positional members, no `-C` (FR-101) |
| Q15 | `max_file_count` charge | Selection skips are charged as allowlist skips; the plan aligns extract, list and verify first (FR-040) |
| Q16 | Filter callback | Excluded for good: `verify` cannot model user code per entry |

## 10. As-built Notes

| Topic | As built |
|-------|----------|
| Differential corpus (SC-001) | Run against bsdtar 3.x for strip 0 to 3 (unix, skipped when bsdtar is missing); GNU tar, node-tar and cpython `tarfile` were not run. The test compares under `ExistingFiles::Overwrite` because bsdtar overwrites |
| `max_path_depth` | A strip count is validated against `max_path_depth` when it is set; lowering the depth afterwards does not revalidate it |
| Strip count validation | A strip count is validated against `max_path_depth` when it is built, so the call order of `max_path_depth` and the strip setter matters; the docs say so. Node `withStripComponents(null)` removes a strip and keeps a flatten, as Python `strip_components = None` does |
| Absolute hardlink target | Where `allow_absolute_paths` admits absolute names, `map_link_target` drops the root or drive prefix as an entry name does, so the target is selected, stripped and flattened with the entry of that name and a fully stripped or unselected target is `HardlinkTargetNotExtracted`; where absolute paths are refused the root is kept and the validator refuses the target exactly as without a selection (#997) |
| Binding selection helpers | One set of core builders (`EntrySelection::with_strip`, `with_flatten`, `with_include_list`, `with_exclude_list`) replaces the helpers duplicated in Python and Node (#998) |
| Per-run state | `finish_scan` on `ExtractTarget` runs the unmatched-include check for TAR, ZIP and 7z, host and sinks, also on empty archives |
| Selection and the extension allowlist | One gate (`ValidatorCore::route_entry_in`) validates the original `SafePath`, decides selection and rewrite, and revalidates a rewritten name only through `SafePath::validate_rewritten_in(&Rewritten)`; `land` and `verify` use the same step (`route_validated`) |

- Collision tracking cost, measured against 3249c959 (accepted miss, #1660): `list` and `verify` of hardlink and duplicate archives under `--strip-components` stay about 23 to 35% slower (target +15%); extraction of the same archives meets its +10% target (#1642).

## 11. Differences from the first plan

- `ArchiveManifest::dispositions` takes `&SecurityConfig` (limits and policies), not nothing; the selection still comes only from the manifest.
- No `ConfigProblem` was added; `UnmatchedInclude` is a top-level `ArchiveError` variant, `HardlinkTargetNotExtracted` and `LinkUnderFlatten` are `Violation` variants.
- Bindings take the selection on `SecurityConfig`, not as per-call keyword arguments or an options object.
- The CLI text output names the skip kind only.
- A hardlink target containing `..` is refused as `PathTraversal` under `--strip-components`; under include/exclude it is matched at its landing (FR-031).

## 12. See Also

- [[constitution]] — project principles (typed validation pipeline, bindings map types only, quota permits)
- [[MOC-specs]] — all specifications
- [[001-security-pipeline/spec]] — `SafePath`, `ValidatorCore`, typed proofs
- [[002-format-handlers/spec]] — extension allowlist order (FR-054), skipped-entry decode bound (FR-053)
- [[003-config-api/spec]] — config builders and `limit.rs` boundary parsing
- [[005-cli/spec]] — `extract`, `list`, `verify` flags and exit codes
- [[015-atomic-force-destination-swap-hardening/spec]] — `--atomic --force` swap
- [[019-verify-and-list-model/spec]] — `landing_paths`, `landings`, verify models extraction (FR-060, FR-061)
- [[020-reader-sink-and-in-memory-api/spec]] — sinks run the same gates
- [[021-create-staging-and-output-policy/spec]] — the pattern grammar (`EntryPattern`) reused here; create `--strip-prefix`
- [[023-entry-selection-glob-patterns/spec]] — glob grammar that replaces the four-variant grammar (#1000)
- [python/cpython `tarfile`](https://docs.python.org/3/library/tarfile.html#tarfile.TarFile.extractall) — `extractall(members=...)` and the `filter` callable
- [PEP 706](https://peps.python.org/pep-0706/) — `tarfile` extraction filters
- [npm/node-tar](https://github.com/npm/node-tar) — `extract({ strip, filter, file list })`
- [tenuo-ai/safe_unzip](https://github.com/tenuo-ai/safe_unzip) — v0.2.0 (2026-10-26): `only()`, `include_glob`/`exclude_glob`, filter callback, `junk_paths` with Unicode case-folded collision detection, `Skip`/`Overwrite`/`Error` overwrite policies
- [GNU tar manual](https://www.gnu.org/software/tar/manual/tar.html) — `--strip-components`, member arguments, `--wildcards`, `--exclude`
- [bsdtar manual](https://man.freebsd.org/cgi/man.cgi?query=bsdtar&sektion=1) — `--strip-components`, `--include`, `--exclude`
- Closed issues #831, #846 (allowlist order and charge), #863 (skipped-entry decode bound in compressed TAR)
