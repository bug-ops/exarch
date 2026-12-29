//! Fixture builders for tests: hand-built ZIP archives, TAR headers, PAX
//! records and GNU sparse members.
//!
//! The lib compiles this module for its own tests; integration tests include it
//! with `#[path = "../src/testkit/mod.rs"]`, and the unpublished
//! `exarch-testkit` crate re-exports the same files for the CLI tests.

pub mod pax;
pub mod raw_tar;
pub mod raw_zip;
pub mod sparse;
