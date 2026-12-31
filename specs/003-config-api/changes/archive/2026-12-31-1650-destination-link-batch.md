---
tags:
  - sdd
  - delta
  - archive
created: 2026-12-31
status: done
related:
  - "[[003-config-api/spec]]"
---

# Delta: destination check and link resolution batch

> [!info] Merged into [[003-config-api/spec]] on 2026-12-31 (#1650-#1662, #1664).

## ADDED

### FR-060b

| FR-060b | `ExtractionOptions` and `ListedExtractOptions` SHALL carry `preflight: DestinationPreflight` (`#[non_exhaustive]` closed enum, `Off` = `off`, default; `Check` = `check`; setter `with_preflight`). WHEN it is `Check` and staging is `InPlace`, `ExtractRequest::extract` and `ListedArchive::extract` SHALL first list the archive and run the destination check under `existing_files` (`Refuse` as `Vacant`, `Skip` and `Overwrite` as `Replaceable`): a foreseen refusal is the plain typed error, never `PartialExtraction`, and leaves the destination unchanged; a passing run gives the result it gives without the option. The check is advisory and does not cover an absent destination, a concurrent process, a lookup limit, an undecidable path, a decode error, a full disk or a `max_total_size` quota spent by hardlink copies. The list pass SHALL report no progress events and SHALL honour cancellation. `Atomic`, `AtomicReplace`, `extract_reserved` and sinks ignore the option without a list pass. `ListedArchive::extract` judges what the listing recorded, so a 7z listed with `StoredTargets::Skip` has no link targets to check (#1654) | must |

## MODIFIED

Old and new show the changed fragment only; the rest of each requirement is unchanged.

### FR-060

Old:

> `Ok` means an in-place run under the declared policy is not refused for a landing, parent, occupant or link target after it has written something, apart from the known limits of FR-127, permissions, space, names the volume rejects, damaged content and a destination that does not exist; `Err` means nothing was written;

New:

> `Ok` means an in-place run under the declared policy is not refused for a landing, parent, occupant or link target after it has written something, apart from the known limits of [[005-cli/spec]] FR-127, a path the check cannot decide, permissions, space, names the volume rejects, damaged content and a destination that does not exist (an absent destination is not simulated: only the hardlink targets of an archive without symlinks are judged); `Err` means nothing was written and is meant to be the refusal extraction raises first, although `DestinationOccupied` names every occupied landing and a run that would refuse more than one entry can be answered with another of them (#1667);

### FR-060

Old:

> measured status (accepted, not met): the check of a symlink archive into an empty destination is 18% slower than before the replay (#1655) | must |

New:

> the performance target for the check of a symlink archive into an empty destination is met (#1655) | must |

### Data Model: ListedExtractOptions

Old:

> | `ListedExtractOptions` | Options of `ListedArchive::extract` | `staging`, `existing_files` |

New:

> | `ListedExtractOptions` | Options of `ListedArchive::extract` | `staging`, `existing_files`, `preflight` |
> | `DestinationPreflight` | Whether an in-place run checks its destination before writing (FR-060b) | `Off` (default), `Check` |

### Data Model: ExtractionOptions

Old:

> | `staging: Staging`, `existing_files: ExistingFiles`, `decode_reuse` |

New:

> | `staging: Staging`, `existing_files: ExistingFiles`, `decode_reuse`, `preflight` |

### FR-049

Old:

> | FR-049 | `ArchiveError::InvalidConfiguration` SHALL carry a `ConfigSetting` (`#[non_exhaustive]`, `as_str()` and `label()`: the `max_*` limits, `decompression_budget`, `allowed_extension`, `banned_path_component`, `output_path`, `source_paths`, `strip_prefix`, `creation_format` (label "creation format"), `atomic_extraction`, `zip_output_writer`, `max_bytes`, `parallel_decode_memory`, `exclude_pattern`, and the enumerated binding arguments `zip_consistency`, `path_model`, `archive_format`, `decode_reuse`, `decode_reuse_limit`, `skip_kind`, `durability`, `stored_targets` (#1098); `archive_path`, `output_directory` and `zip_archive` were removed in #897 and #901) and a `ConfigProblem` (`#[non_exhaustive]`: `Zero`, `Negative`, `NotFinite`, `NotWholeNumber`, `TooLarge { max }`, `NotSet`, `NoneProvided`, `NoParent`, `NotSupported`, `CannotTargetSink`, `RemovesWholeName`, `NotAtStart`, and the entry problems `Empty`, `OnlyIgnoredCharacters`, `BlankOrControl`, `PaddedWithBlank`, `ContainsSeparator`, `InnerDot`, `DotEntry`, `ContainsNul`, `TooLong`, `NotOneOf { allowed: &'static [&'static str] }` (a value outside an enumerated set, used by the bindings; the message lists the accepted values), `NotCreatable { format: ExtractOnlyFormat }` (a format that can be read but not created; renders `7z archive creation is not supported`), `ExcludePatternRefused { pattern, reason: PatternRefusal }` (see [[021-create-staging-and-output-policy/spec]]); `NotPositive`, `NotGreaterThanZero`, `NotPositiveWholeNumber` were removed in #913 and `OpenedForOtherPolicy`, `OpenedUnderSmallerZstdWindow` in #901) instead of a reason string; `FfiKind::InvalidConfiguration` SHALL name the setting, exposed as `setting` in Python and Node and `error.setting` in CLI `--json` (v0.8.0, #870, #894) | must |

New:

> | FR-049 | `ArchiveError::InvalidConfiguration` SHALL carry a `ConfigSetting` (`preflight` included; `#[non_exhaustive]`, `as_str()` and `label()`: the `max_*` limits, `decompression_budget`, `allowed_extension`, `banned_path_component`, `output_path`, `source_paths`, `strip_prefix`, `creation_format` (label "creation format"), `atomic_extraction`, `zip_output_writer`, `max_bytes`, `parallel_decode_memory`, `exclude_pattern`, and the enumerated binding arguments `zip_consistency`, `path_model`, `archive_format`, `decode_reuse`, `decode_reuse_limit`, `skip_kind`, `durability`, `stored_targets` (#1098); `archive_path`, `output_directory` and `zip_archive` were removed in #897 and #901) and a `ConfigProblem` (`#[non_exhaustive]`: `Zero`, `Negative`, `NotFinite`, `NotWholeNumber`, `TooLarge { max }`, `NotSet`, `NoneProvided`, `NoParent`, `NotSupported`, `CannotTargetSink`, `RemovesWholeName`, `NotAtStart`, and the entry problems `Empty`, `OnlyIgnoredCharacters`, `BlankOrControl`, `PaddedWithBlank`, `ContainsSeparator`, `InnerDot`, `DotEntry`, `ContainsNul`, `TooLong`, `NotOneOf { allowed: &'static [&'static str] }` (a value outside an enumerated set, used by the bindings; the message lists the accepted values), `NotCreatable { format: ExtractOnlyFormat }` (a format that can be read but not created; renders `7z archive creation is not supported`), `ExcludePatternRefused { pattern, reason: PatternRefusal }` (see [[021-create-staging-and-output-policy/spec]]); `NotPositive`, `NotGreaterThanZero`, `NotPositiveWholeNumber` were removed in #913 and `OpenedForOtherPolicy`, `OpenedUnderSmallerZstdWindow` in #901) instead of a reason string; `FfiKind::InvalidConfiguration` SHALL name the setting, exposed as `setting` in Python and Node and `error.setting` in CLI `--json` (v0.8.0, #870, #894) | must |

## Deviations

- #1654 is opt-in with default `off`, by user decision.
