//! One archive run through every view that gives a verdict: `verify`, `list`,
//! `extract` (in place and atomic) and the in-memory sink.

#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::io::Cursor;

use exarch_core::ArchiveError;
use exarch_core::ArchiveReader;
use exarch_core::Disposition;
use exarch_core::ErrorCode;
use exarch_core::ExtractRequest;
use exarch_core::ExtractionOptions;
use exarch_core::ExtractionReport;
use exarch_core::MemorySink;
use exarch_core::PathModel;
use exarch_core::SecurityConfig;
use exarch_core::SeekableFormat;
use exarch_core::SinkExtractRequest;
use exarch_core::Staging;
use exarch_core::SubCode;
use exarch_core::list_archive;
use exarch_core::verify_archive;
use tempfile::TempDir;

/// The typed identity of a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub sub_code: Option<&'static str>,
    pub io_kind: Option<std::io::ErrorKind>,
}

pub fn refusal(error: &ArchiveError) -> Refusal {
    let kind = error.ffi_kind();
    Refusal {
        code: kind.code(),
        sub_code: kind.sub_code().map(SubCode::as_str),
        io_kind: kind.io_kind(),
    }
}

pub fn cause(error: &ArchiveError) -> &ArchiveError {
    match error {
        ArchiveError::PartialExtraction(partial) => cause(partial.cause()),
        other => other,
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Format {
    Tar,
    Zip,
}

pub fn config() -> SecurityConfig {
    SecurityConfig::default()
        .with_allow_symlinks(true)
        .with_allow_hardlinks(true)
}

/// What every view said about one archive.
pub struct Views {
    pub dir: TempDir,
    pub extract: Result<ExtractionReport, ArchiveError>,
    pub atomic: Result<ExtractionReport, ArchiveError>,
    pub verify: Vec<Refusal>,
    pub list_refused: bool,
    pub sink: Result<ExtractionReport, ArchiveError>,
}

pub fn run(format: Format, bytes: &[u8], config: &SecurityConfig) -> Views {
    let dir = TempDir::new().unwrap();
    let name = match format {
        Format::Tar => "a.tar",
        Format::Zip => "a.zip",
    };
    let archive = dir.path().join(name);
    std::fs::write(&archive, bytes).unwrap();

    let extract = ExtractRequest::new(config).extract(&archive, dir.path().join("out"));
    let atomic = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_staging(Staging::Atomic))
        .extract(&archive, dir.path().join("atomic"));

    let verify = match verify_archive(&archive, config) {
        Ok(report) => report
            .issues()
            .iter()
            .filter_map(|issue| issue.ffi_kind())
            .map(|kind| Refusal {
                code: kind.code(),
                sub_code: kind.sub_code().map(SubCode::as_str),
                io_kind: kind.io_kind(),
            })
            .collect(),
        Err(error) => vec![refusal(&error)],
    };

    let list_refused = list_archive(&archive, config).map_or(true, |manifest| {
        manifest
            .dispositions(config)
            .any(|(_, d)| matches!(d, Disposition::Refuse))
    });

    let reader = match format {
        Format::Tar => ArchiveReader::tar(Cursor::new(bytes.to_vec()), None),
        Format::Zip => ArchiveReader::seekable(Cursor::new(bytes.to_vec()), SeekableFormat::Zip),
    };
    let mut memory = MemorySink::default().with_path_model(PathModel::Host);
    let sink = SinkExtractRequest::new(config).extract(reader, &mut memory);

    Views {
        dir,
        extract,
        atomic,
        verify,
        list_refused,
        sink,
    }
}

impl Views {
    /// Every view accepts the archive.
    pub fn assert_accepted(&self, label: &str) {
        for (view, outcome) in [
            ("extract", &self.extract),
            ("atomic", &self.atomic),
            ("sink", &self.sink),
        ] {
            assert!(outcome.is_ok(), "{label}: {view}: {outcome:?}");
        }
        assert!(self.verify.is_empty(), "{label}: verify {:?}", self.verify);
        assert!(!self.list_refused, "{label}: list refuses");
    }

    /// Every view refuses, with `expected` wherever the view carries a type.
    pub fn assert_refused(&self, label: &str, expected: &Refusal) {
        for (view, outcome) in [
            ("extract", &self.extract),
            ("atomic", &self.atomic),
            ("sink", &self.sink),
        ] {
            match outcome {
                Ok(report) => panic!("{label}: {view} accepts: {report:?}"),
                Err(error) => {
                    assert_eq!(&refusal(cause(error)), expected, "{label}: {view}: {error}");
                }
            }
        }
        assert_eq!(
            self.verify.first(),
            Some(expected),
            "{label}: verify {:?}",
            self.verify
        );
        assert!(self.list_refused, "{label}: list accepts");
    }
}

/// A TAR member whose link target may exceed the header field, written as a
/// PAX `linkpath` record.
pub fn tar_long_link(entry: tar::EntryType, name: &str, target: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append_pax_extensions([("linkpath", target.as_bytes())])
        .unwrap();
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(entry);
    header.set_size(0);
    header.set_mode(0o644);
    builder
        .append_data(&mut header, name, std::io::empty())
        .unwrap();
    let mut bytes = builder.into_inner().unwrap();
    bytes.truncate(bytes.len() - 1024);
    bytes
}
