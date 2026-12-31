//! Archive format implementations.

pub(crate) mod bounded_read;
pub(crate) mod chunk_search;
pub(crate) mod collision_marks;
pub(crate) mod common;
pub(crate) mod compression;
pub(crate) mod detect;
pub(crate) mod dir_walker;
pub(crate) mod file_identity;
pub(crate) mod handle_resolution;
pub(crate) mod io_marker;
#[cfg(unix)]
pub(crate) mod kept_targets;
pub(crate) mod le;
#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "tests assert by panicking")]
mod link_steps_tests;
pub(crate) mod occupant;
pub(crate) mod output_root;
pub(crate) mod pinned_dir;
#[cfg(any(windows, test))]
pub(crate) mod reparse;
pub(crate) mod run_record;
pub(crate) mod sevenz;
pub(crate) mod short_name;
pub(crate) mod source_fault;
pub(crate) mod spool;
pub(crate) mod tar;
pub(crate) mod tar_extension_headers;
pub(crate) mod tar_metadata_limit;
pub(crate) mod target;
pub(crate) mod traits;
pub(crate) mod zip;
pub(crate) mod zip_reuse;
pub(crate) mod zip_structure;
pub(crate) mod zip_tail;
pub(crate) mod zstd_window;

// Re-export main types for convenience
pub use compression::CompressionCodec;
pub(crate) use sevenz::SevenZArchive;
pub(crate) use tar::TarArchive;
pub(crate) use zip::ZipArchive;
