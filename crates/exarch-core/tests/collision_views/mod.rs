//! A collision row run through every view under `--strip-components 1`.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::io::Cursor;
use std::num::NonZeroU64;
use std::path::Path;

use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::Disposition;
use exarch_core::EntrySelection;
use exarch_core::ErrorCode;
use exarch_core::ExistingFiles;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ExtractionReport;
use exarch_core::MemorySink;
use exarch_core::PathModel;
use exarch_core::SecurityConfig;
use exarch_core::SinkExtractRequest;
use exarch_core::Staging;
use exarch_core::StripComponents;
use exarch_core::SubCode;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use tempfile::TempDir;

use crate::link_views::Refusal;
use crate::link_views::cause;
use crate::link_views::config;
use crate::link_views::refusal;
use crate::sink_support::tar_archive;
use crate::sink_support::tar_dir;
use crate::sink_support::tar_file;
use crate::sink_support::tar_hardlink;
use crate::sink_support::tar_symlink;

#[derive(Clone, Copy)]
pub enum Entry {
    F(&'static str, &'static str),
    D(&'static str),
    L(&'static str, &'static str),
    H(&'static str, &'static str),
}

/// A view where the spec puts another refusal before the second-pass one.
#[derive(Clone, Copy)]
pub enum Except {
    /// The extraction view stops at an earlier entry, naming `message`
    /// (022 FR-020 and FR-043: first pass, then second pass in archive order).
    Earlier {
        view: &'static str,
        message: &'static str,
    },
    /// `verify` reports the ambiguity after another finding (019 FR-043).
    VerifyLater,
}

const AMBIGUOUS: Refusal = Refusal {
    code: ErrorCode::SecurityViolation,
    sub_code: Some("LINK_TARGET"),
    io_kind: None,
};

fn tar_of(entries: &[Entry]) -> Vec<u8> {
    let members: Vec<_> = entries
        .iter()
        .map(|entry| match *entry {
            Entry::F(name, data) => tar_file(name, data.as_bytes()),
            Entry::D(name) => tar_dir(name),
            Entry::L(name, target) => tar_symlink(name, target),
            Entry::H(name, target) => tar_hardlink(name, target),
        })
        .collect();
    tar_archive(&members)
}

fn strip_one() -> SecurityConfig {
    let base = config();
    let strip = StripComponents::new(NonZeroU64::MIN, base.max_path_depth).unwrap();
    base.with_selection(EntrySelection::default().with_strip(Some(strip)))
}

struct Case {
    dir: TempDir,
    config: SecurityConfig,
    bytes: Vec<u8>,
}

impl Case {
    fn new(entries: &[Entry]) -> Self {
        let dir = TempDir::new().unwrap();
        let bytes = tar_of(entries);
        std::fs::write(dir.path().join("a.tar"), &bytes).unwrap();
        Self {
            dir,
            config: strip_one(),
            bytes,
        }
    }

    fn extract(&self, out: &str, options: ExtractionOptions) -> Outcome {
        ExtractRequest::new(&self.config)
            .with_options(options)
            .extract(self.dir.path().join("a.tar"), self.dir.path().join(out))
    }

    fn sink(&self, model: PathModel) -> Outcome {
        let reader = ArchiveReader::tar(Cursor::new(self.bytes.clone()), None);
        let mut memory = MemorySink::default().with_path_model(model);
        SinkExtractRequest::new(&self.config).extract(reader, &mut memory)
    }

    fn extractions(&self) -> Vec<(&'static str, Outcome)> {
        let overwrite = ExtractionOptions::default().with_existing_files(ExistingFiles::Overwrite);
        vec![
            ("skip", self.extract("skip", ExtractionOptions::default())),
            ("overwrite", self.extract("overwrite", overwrite)),
            (
                "atomic",
                self.extract(
                    "atomic",
                    ExtractionOptions::default().with_staging(Staging::Atomic),
                ),
            ),
            ("sink", self.sink(PathModel::Host)),
        ]
    }

    /// The views that do not refuse the row as ambiguous, each with what it
    /// said instead.
    fn dissenters(&self, except: &[Except]) -> Vec<String> {
        let mut dissenters = Vec::new();
        for (view, outcome) in self.extractions() {
            let earlier = except.iter().find_map(|e| match *e {
                Except::Earlier { view: v, message } if v == view => Some(message),
                _ => None,
            });
            match outcome {
                Ok(report) => dissenters.push(format!("{view} accepts: {report:?}")),
                Err(error) => {
                    let expected = earlier.map_or_else(
                        || refusal(cause(&error)) == AMBIGUOUS,
                        |message| error.to_string().contains(message),
                    );
                    if !expected {
                        dissenters.push(format!("{view}: {error}"));
                    }
                }
            }
            let link = self.dir.path().join(view).join("h");
            if link.symlink_metadata().is_ok() {
                dissenters.push(format!("{view} leaves the hardlink behind"));
            }
        }
        let archive = self.dir.path().join("a.tar");
        let report = verify_archive(&archive, &self.config).unwrap();
        let mut refusals = report.issues().iter().filter_map(|issue| {
            let kind = issue.ffi_kind()?;
            Some(Refusal {
                code: kind.code(),
                sub_code: kind.sub_code().map(SubCode::as_str),
                io_kind: kind.io_kind(),
            })
        });
        let found = if except.iter().any(|e| matches!(e, Except::VerifyLater)) {
            refusals.any(|r| r == AMBIGUOUS)
        } else {
            refusals.next() == Some(AMBIGUOUS)
        };
        if !found {
            dissenters.push(format!("verify: {:?}", report.issues()));
        }
        let listed_refusal = list_archive(&archive, &self.config).map_or(true, |manifest| {
            manifest
                .dispositions(&self.config)
                .any(|(_, d)| matches!(d, Disposition::Refuse))
        });
        if !listed_refusal {
            dissenters.push("list accepts".to_owned());
        }
        dissenters
    }
}

type Outcome = Result<ExtractionReport, ArchiveError>;

pub fn assert_every_view_refuses_as_ambiguous(label: &str, entries: &[Entry]) {
    assert_ambiguous_except(label, entries, &[]);
}

/// As [`assert_every_view_refuses_as_ambiguous`], with the views of `except`
/// refusing for their stated earlier reason.
pub fn assert_ambiguous_except(label: &str, entries: &[Entry], except: &[Except]) {
    let dissenters = Case::new(entries).dissenters(except);
    assert!(dissenters.is_empty(), "{label}: {dissenters:#?}");
}

/// Whether the volume of `dir` resolves two spellings of one name to one file.
fn volume_folds(dir: &Path, one: &str, other: &str) -> bool {
    let probe = TempDir::new_in(dir).unwrap();
    std::fs::write(probe.path().join(one), b"").unwrap();
    probe.path().join(other).exists()
}

/// A row whose two files differ only in spelling: refused where the volume
/// holds them as one file, otherwise extracted with the `expected` bytes.
pub fn assert_same_file_collision(label: &str, entries: &[Entry], expected: &str) {
    let case = Case::new(entries);
    let (Entry::F(one, _), Entry::F(other, _)) = (entries[0], entries[1]) else {
        panic!("{label}: the row starts with its two files");
    };
    let name = |path: &'static str| path.rsplit('/').next().unwrap();
    if volume_folds(case.dir.path(), name(one), name(other)) {
        let dissenters = case.dissenters(&[]);
        assert!(dissenters.is_empty(), "{label}: {dissenters:#?}");
    } else {
        for (view, outcome) in case.extractions().into_iter().take(3) {
            outcome.unwrap_or_else(|e| panic!("{label}: {view}: {e}"));
            let link = case.dir.path().join(view).join("h");
            assert_eq!(std::fs::read_to_string(link).unwrap(), expected, "{label}");
        }
    }
}
