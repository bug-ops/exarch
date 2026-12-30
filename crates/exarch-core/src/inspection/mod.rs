//! Archive inspection without extraction.
//!
//! This module provides functions to inspect archive contents and verify
//! their security without writing files to disk.
//!
//! # Examples
//!
//! ```no_run
//! use exarch_core::SecurityConfig;
//! use exarch_core::list_archive;
//! use exarch_core::verify_archive;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = SecurityConfig::default();
//!
//! // List archive contents
//! let manifest = list_archive("archive.tar.gz", &config)?;
//! println!("Archive contains {} files", manifest.total_entries());
//!
//! // Verify archive security
//! let report = verify_archive("archive.tar.gz", &config)?;
//! if report.is_safe() {
//!     println!("Archive is safe to extract");
//! }
//! # Ok(())
//! # }
//! ```

pub(crate) mod integrity;
pub(crate) mod landing;
pub(crate) mod list;
pub(crate) mod manifest;
pub(crate) mod overlay;
pub(crate) mod report;
pub(crate) mod verify;

pub use landing::Disposition;
pub use landing::DispositionKind;
pub use landing::Landing;
pub use landing::LandingKind;
pub use landing::LandingPath;
pub use landing::VolumeIdentity;
pub(crate) use list::list_archive;
pub(crate) use list::list_archive_with_progress;
pub use manifest::ArchiveEntry;
pub use manifest::ArchiveManifest;
pub use manifest::EntryCompression;
pub use manifest::EntryEncryption;
pub use manifest::LinkTarget;
pub use manifest::LinkTargetState;
pub use manifest::ManifestEntryKind;
pub use manifest::ManifestEntryType;
pub use manifest::OversizedEntry;
pub use manifest::SolidBlock;
pub use manifest::UnixTime;
pub use report::CheckStatus;
pub use report::Finding;
pub use report::Heuristic;
pub use report::IntegrityGaps;
pub use report::IntegrityStatus;
pub use report::IssueCategory;
pub use report::IssueSeverity;
pub use report::NameCollisionKind;
pub use report::PathOccupant;
pub use report::UnverifiedEntry;
pub use report::UnverifiedReason;
pub use report::VerificationIssue;
pub use report::VerificationReport;
pub use report::VerificationStatus;
pub(crate) use verify::verify_archive;
pub(crate) use verify::verify_archive_with_progress;
